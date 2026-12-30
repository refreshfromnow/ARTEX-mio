package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

const (
	// VerifierAgentKey is the built-in system agent key for independent
	// pre-ingestion finding verification.
	VerifierAgentKey = db.FindingVerifierAgentKey

	// MinFindingEvidenceNonWhitespaceRunes is the deterministic minimum evidence
	// length required by report_finding even when model verification is disabled.
	MinFindingEvidenceNonWhitespaceRunes = 20

	// MaxFindingRejectionsPerIntent caps valid reject verdicts per intent within
	// a run; inconclusive verdicts and operational failures do not count.
	MaxFindingRejectionsPerIntent = 2
)

// ErrVerifierInternalOnly prevents running the internal verifier role via
// generic conversation chat entry points.
var ErrVerifierInternalOnly = errors.New("发现入库核验（verifier）是内部核验角色，不能通过通用对话入口直接运行")

// FindingVerdictKind enumerates the structured decisions emitted by the
// independent finding verifier.
type FindingVerdictKind string

const (
	VerdictApprove      FindingVerdictKind = "approve"
	VerdictReject       FindingVerdictKind = "reject"
	VerdictInconclusive FindingVerdictKind = "inconclusive"
)

// FindingReviewRejection is returned by a FindingRecorder when the verifier
// produces a valid reject or inconclusive decision. Other errors (model/DB
// failure, timeout, cancellation, missing/invalid verdict) MUST NOT wrap this
// error so the submission guard fails closed without incrementing rejection
// counts or blocking retries.
type FindingReviewRejection struct {
	Verdict FindingVerdictKind
	Reason  string
}

func (e *FindingReviewRejection) Error() string {
	if e == nil {
		return "独立核验未通过，未写入漏洞"
	}
	reason := strings.TrimSpace(e.Reason)
	switch e.Verdict {
	case VerdictInconclusive:
		if reason == "" {
			return "独立核验无法确认该发现（inconclusive），未写入漏洞"
		}
		return fmt.Sprintf("独立核验无法确认该发现（inconclusive）：%s", reason)
	default:
		if reason == "" {
			return "独立核验已驳回该发现（reject），未写入漏洞"
		}
		return fmt.Sprintf("独立核验已驳回该发现（reject）：%s", reason)
	}
}

func countNonWhitespaceRunes(s string) int {
	n := 0
	for _, r := range s {
		if !unicode.IsSpace(r) {
			n++
		}
	}
	return n
}

func normalizeCompactText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func findingSubmissionFingerprint(in db.RecordFindingInput) string {
	assets := make([]int64, 0, len(in.AssetIDs))
	seen := make(map[int64]bool, len(in.AssetIDs))
	for _, id := range in.AssetIDs {
		if id > 0 && !seen[id] {
			seen[id] = true
			assets = append(assets, id)
		}
	}
	sort.Slice(assets, func(i, j int) bool { return assets[i] < assets[j] })
	canonical := struct {
		VulnClass string  `json:"vulnclass"`
		Name      string  `json:"name"`
		Severity  string  `json:"severity"`
		Summary   string  `json:"summary"`
		Evidence  string  `json:"evidence"`
		AssetIDs  []int64 `json:"asset_ids"`
	}{
		VulnClass: strings.ToLower(normalizeCompactText(in.VulnClass)),
		Name:      normalizeCompactText(in.Name),
		Severity:  strings.ToLower(normalizeCompactText(in.Severity)),
		Summary:   normalizeCompactText(in.Summary),
		Evidence:  normalizeCompactText(in.Evidence),
		AssetIDs:  assets,
	}
	raw, _ := json.Marshal(canonical)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type findingSubmissionGuard struct {
	mu       sync.Mutex
	inFlight map[string]bool
	blocked  map[int64]map[string]FindingVerdictKind
	rejects  map[int64]int
}

func findingFallbackHint(intelOn bool) string {
	if intelOn {
		return "（开启任务情报时也可记为 lead 情报）"
	}
	return ""
}

func (g *findingSubmissionGuard) begin(intentID int64, fp string, intelOn bool) (func(), error) {
	key := fmt.Sprintf("%d:%s", intentID, fp)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rejects[intentID] >= MaxFindingRejectionsPerIntent {
		return nil, fmt.Errorf("当前意图已累计 %d 次有效驳回，停止接受 report_finding；请改用 record_fact(confidence=\"inferred\")%s 记录待确认信息", MaxFindingRejectionsPerIntent, findingFallbackHint(intelOn))
	}
	if prev, exists := g.blocked[intentID][fp]; exists {
		return nil, fmt.Errorf("相同内容的发现本轮已被独立核验判定为 %s，不可原样重复提交；请补充新的有效实测对照证据，或改用 record_fact(confidence=\"inferred\")%s 记录待确认信息", prev, findingFallbackHint(intelOn))
	}
	if g.inFlight[key] {
		return nil, errors.New("相同内容的发现正在进行入库核验，请等待当前核验完成后再决定后续操作")
	}
	if g.inFlight == nil {
		g.inFlight = map[string]bool{}
	}
	g.inFlight[key] = true
	released := false
	return func() {
		g.mu.Lock()
		if !released {
			delete(g.inFlight, key)
			released = true
		}
		g.mu.Unlock()
	}, nil
}

func (g *findingSubmissionGuard) finish(intentID int64, fp string, err error, intelOn bool) error {
	if err == nil {
		return nil
	}
	var rej *FindingReviewRejection
	if !errors.As(err, &rej) {
		// Fail closed without consuming rejection budget or blocking retry.
		return err
	}
	g.mu.Lock()
	if g.blocked == nil {
		g.blocked = map[int64]map[string]FindingVerdictKind{}
	}
	if g.blocked[intentID] == nil {
		g.blocked[intentID] = map[string]FindingVerdictKind{}
	}
	g.blocked[intentID][fp] = rej.Verdict
	var count int
	if rej.Verdict == VerdictReject {
		if g.rejects == nil {
			g.rejects = map[int64]int{}
		}
		g.rejects[intentID]++
		count = g.rejects[intentID]
	}
	g.mu.Unlock()

	reason := strings.TrimSpace(rej.Reason)
	if reason == "" {
		reason = "未通过独立入库核验"
	}
	hint := findingFallbackHint(intelOn)
	if rej.Verdict == VerdictInconclusive {
		return fmt.Errorf("独立核验暂无法确认该发现（inconclusive，未入库且不计入驳回次数）：%s。同一内容本轮不可原样重复提交，请改用 record_fact(confidence=\"inferred\")%s 留痕。", reason, hint)
	}
	if count >= MaxFindingRejectionsPerIntent {
		return fmt.Errorf("独立核验驳回（第 %d/%d 次，已达本意图驳回上限）：%s。本意图停止接受 report_finding，请改用 record_fact(confidence=\"inferred\")%s 记录待确认信息。", count, MaxFindingRejectionsPerIntent, reason, hint)
	}
	return fmt.Errorf("独立核验驳回（第 %d/%d 次）：%s。同一内容本轮不可原样重复提交；请补充真实异常与正常对照证据后再提交，或改用 record_fact(confidence=\"inferred\")%s。", count, MaxFindingRejectionsPerIntent, reason, hint)
}

func isZeroJSONIntent(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s == "" || s == "null" || s == `""` || s == "0" || s == `"0"`
}

func (t *ToolSet) lookupLocalNode(id int64) (*db.Node, error) {
	if t.intentLookup != nil {
		return t.intentLookup(id)
	}
	if t.ts == nil {
		return nil, nil
	}
	return t.ts.GetNode(id)
}

func (t *ToolSet) hasSuccessfulExternalCheck(ctx context.Context, intentID int64) (bool, error) {
	if t.externalCheckFn != nil {
		return t.externalCheckFn(ctx, intentID)
	}
	if t.ts == nil {
		return false, nil
	}
	return t.ts.HasSuccessfulExternalCheck(ctx, intentID)
}

func (t *ToolSet) proveGoalTx(ctx context.Context, goalID, evidenceID int64) (bool, int, error) {
	if t.proveGoalFn != nil {
		return t.proveGoalFn(ctx, goalID, evidenceID)
	}
	if t.ts == nil {
		return false, 0, db.ErrInvalidGoalNode
	}
	return t.ts.ProveGoal(ctx, goalID, evidenceID)
}

// validateFindingSubmission enforces Layer-1 deterministic submission gates
// that stay active even when independent model verification is turned off.
func (t *ToolSet) validateFindingSubmission(ctx context.Context, rawIntent json.RawMessage, input *db.RecordFindingInput) error {
	if strings.TrimSpace(input.VulnClass) == "" {
		return errors.New("vulnclass 不能为空")
	}
	if strings.TrimSpace(input.Severity) == "" {
		return errors.New("severity 不能为空")
	}
	if strings.TrimSpace(input.Summary) == "" {
		return errors.New("summary 不能为空")
	}
	if countNonWhitespaceRunes(input.Evidence) < MinFindingEvidenceNonWhitespaceRunes {
		return fmt.Errorf("report_finding 要求 evidence 必填且至少包含 %d 个非空白字符（请提供真实触发命令/请求响应与正常对照材料）", MinFindingEvidenceNonWhitespaceRunes)
	}

	var intentID int64
	if !isZeroJSONIntent(rawIntent) {
		intentID = pid(rawIntent)
		if intentID <= 0 {
			return errors.New("intent_id 必须为正整数")
		}
	} else {
		if t.ownerNode > 0 {
			node, err := t.lookupLocalNode(t.ownerNode)
			if err != nil {
				return fmt.Errorf("解析当前意图节点失败: %w", err)
			}
			if node != nil && node.Kind == db.KindIntent {
				intentID = t.ownerNode
			}
		}
		if intentID <= 0 {
			if ri := RunInfoFrom(ctx); ri.IntentID > 0 {
				intentID = ri.IntentID
			}
		}
	}

	if intentID > 0 {
		node, err := t.lookupLocalNode(intentID)
		if err != nil {
			return fmt.Errorf("校验 intent_id 失败: %w", err)
		}
		if node == nil || node.Kind != db.KindIntent {
			return errors.New("intent_id 必须是当前任务探索图中的有效意图节点（关联任务意图只读）")
		}
		ok, err := t.hasSuccessfulExternalCheck(ctx, intentID)
		if err != nil {
			return fmt.Errorf("校验意图外部执行记录失败: %w", err)
		}
		if !ok {
			return errors.New("当前意图缺少成功完成的外部检查工具结果，拒绝提交 report_finding；请先完成实际探测验证，或改用 record_fact 记录观察")
		}
	}
	input.IntentID = intentID
	return nil
}
