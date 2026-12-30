package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// FindingVerifierAgentKey is the built-in system agent key used for
	// independent pre-ingestion finding verification.
	FindingVerifierAgentKey = "verifier"

	// DefaultFindingReviewActivitiesLimit is the maximum number of recent
	// external tool results preloaded for a verification session.
	DefaultFindingReviewActivitiesLimit = 24

	// MaxActivityDetailReadBytes caps one paginated read_activity_detail call.
	MaxActivityDetailReadBytes = 8192
)

var (
	ErrFindingFalsePositive = errors.New("该发现已标记为误报（false_positive），不能用于证明目标达成")
	ErrActivityNotFound     = errors.New("未找到属于当前探索与意图的活动记录")
	ErrInvalidGoalNode      = errors.New("goal_id 必须是本任务的目标节点（关联任务目标只读）")
	ErrInvalidEvidenceNode  = errors.New("evidence_id 必须是本任务或直接关联任务的事实/漏洞节点")
)

// nonExternalCheckTools enumerates internal graph, asset, intelligence, traffic,
// local filesystem, planning, and platform-management tools that do NOT perform
// live external target checks.
var nonExternalCheckTools = map[string]bool{
	// Exploration graph & planning tools
	"graph_overview":          true,
	"list_findings":           true,
	"list_facts":              true,
	"node_detail":             true,
	"expand_digest":           true,
	"get_worker_output":       true,
	"get_worker_trace":        true,
	"list_worker_traces":      true,
	"search_all_worker_traces": true,
	"list_goals":              true,
	"add_intent":              true,
	"prove_goal":              true,
	"goal_met":                true,
	"kill_work":               true,
	"steer_work":              true,
	"report_finding":          true,
	"record_fact":             true,
	"add_hint":                true,
	"set_goals":               true,
	"set_constraints":         true,
	// Asset & company store tools
	"list_assets":          true,
	"insert_assets":        true,
	"asset_neighbors":      true,
	"list_companies":       true,
	"add_company_scope":    true,
	"add_task_scope":       true,
	"list_untested_assets": true,
	// Task intelligence tools
	"record_intelligence":        true,
	"list_intelligence":          true,
	"get_intelligence":           true,
	"update_intelligence_status": true,
	// Traffic, finding evidence, report, retest & verifier internal tools
	"traffic_search":             true,
	"traffic_get":                true,
	"traffic_blob":               true,
	"get_finding_traffic":        true,
	"bind_finding_traffic":       true,
	"update_finding_report":      true,
	"get_finding_retest_context": true,
	"record_finding_retest_result": true,
	"read_activity_detail":       true,
	"submit_finding_verdict":     true,
	"search_finding_duplicates":  true,
	"get_finding_record":         true,
	"merge_finding_records":      true,
	// Cross-task orchestration & platform management tools
	"list_tasks":               true,
	"list_llm_profiles":        true,
	"spawn_task":               true,
	"pause_task":               true,
	"resume_task":              true,
	"get_task_graph":           true,
	"list_task_findings":       true,
	"add_task_hint":            true,
	"set_task_goals":           true,
	"add_task_intent":          true,
	"get_task_worker_trace":    true,
	"list_task_worker_traces":  true,
	"search_task_worker_traces": true,
	"get_task_node_detail":     true,
	"read_task_file":           true,
	"list_proxy_pool":          true,
	"set_task_proxy":           true,
	"list_task_schedules":      true,
	"create_task_schedule":     true,
	"update_task_schedule":     true,
	"delete_task_schedule":     true,
	"create_skill":             true,
	"update_skill":             true,
	"create_custom_tool":       true,
	"update_custom_tool":       true,
	"create_mcp":               true,
	"update_mcp":               true,
	// Local filesystem, scheduling, search, and SDK meta tools
	"Read":             true,
	"Write":            true,
	"Edit":             true,
	"MultiEdit":        true,
	"LS":               true,
	"Glob":             true,
	"Grep":             true,
	"Sleep":            true,
	"sleep":            true,
	"TodoWrite":        true,
	"Skill":            true,
	"TaskOutput":       true,
	"TaskStop":         true,
	"TaskList":         true,
	"SearchExtraTools": true,
	"ExecuteExtraTool": true,
	"WebSearch":        true,
	"web_search":       true,
	"shell_close":      true,
}

// IsExternalCheckTool reports whether a recorded activity tool name represents
// an external target check (Bash, WebFetch, interactive shell_*, MCP, or custom
// command/script/http tools) rather than pure graph, asset, or local-file I/O.
func IsExternalCheckTool(tool string) bool {
	name := strings.TrimSpace(tool)
	if name == "" {
		return false
	}
	if nonExternalCheckTools[name] || strings.Contains(name, "finding_case") {
		return false
	}
	if name == "Bash" || name == "WebFetch" || strings.HasPrefix(name, "mcp__") {
		return true
	}
	if strings.HasPrefix(name, "shell_") {
		return name != "shell_close"
	}
	// Remaining non-internal tools are user-defined custom command/script/http tools.
	return true
}

// IntentExternalActivity pairs one external tool_result activity row with its
// originating tool_use input for finding verification previews.
type IntentExternalActivity struct {
	ResultActivityID int64     `json:"activity_id"`
	CallActivityID   int64     `json:"call_activity_id,omitempty"`
	Tool             string    `json:"tool"`
	ToolUseID        string    `json:"tool_use_id,omitempty"`
	IsError          bool      `json:"is_error"`
	Input            string    `json:"input,omitempty"`
	Output           string    `json:"output"`
	OutputBytes      int       `json:"output_bytes"`
	CreatedAt        time.Time `json:"created_at"`
}

// ActivityDetailChunk is one UTF-8-aligned byte page returned by
// ReadIntentActivityDetail.
type ActivityDetailChunk struct {
	ActivityID int64  `json:"activity_id"`
	Kind       string `json:"kind"`
	Tool       string `json:"tool"`
	IsError    bool   `json:"is_error"`
	Content    string `json:"content"`
	Offset     int    `json:"offset"`
	NextOffset int    `json:"next_offset"`
	TotalBytes int    `json:"total_bytes"`
	Truncated  bool   `json:"truncated"`
}

// SliceUTF8Chunk returns up to maxBytes starting at byte offset from raw while
// guaranteeing that startOffset and nextOffset both align cleanly on UTF-8
// rune starts (or totalBytes at EOF).
func SliceUTF8Chunk(raw string, offset, maxBytes int) (chunk string, startOffset int, totalBytes int, nextOffset int, truncated bool, err error) {
	if offset < 0 {
		return "", 0, 0, 0, false, errors.New("offset 不能为负数")
	}
	if maxBytes <= 0 || maxBytes > MaxActivityDetailReadBytes {
		maxBytes = MaxActivityDetailReadBytes
	}
	b := []byte(raw)
	totalBytes = len(b)
	if offset > totalBytes {
		return "", totalBytes, totalBytes, totalBytes, false, errors.New("offset 超出内容长度")
	}
	if offset == totalBytes {
		return "", totalBytes, totalBytes, totalBytes, false, nil
	}
	// If a caller passes a mid-rune offset, snap forward to the next rune start
	// so we never emit leading orphaned UTF-8 continuation bytes.
	for offset < totalBytes && !utf8.RuneStart(b[offset]) {
		offset++
	}
	startOffset = offset
	if offset >= totalBytes {
		return "", totalBytes, totalBytes, totalBytes, false, nil
	}
	end := offset + maxBytes
	if end > totalBytes {
		end = totalBytes
	}
	if end < totalBytes {
		// Trim any incomplete trailing multi-byte UTF-8 sequence so both the
		// returned chunk and nextOffset align cleanly on rune boundaries.
		start := end - 1
		for start > offset && (end-start) < utf8.UTFMax && !utf8.RuneStart(b[start]) {
			start--
		}
		if start > offset && utf8.RuneStart(b[start]) && !utf8.FullRune(b[start:end]) {
			end = start
		} else if start == offset && utf8.RuneStart(b[start]) && !utf8.FullRune(b[start:end]) {
			// Single rune exceeds maxBytes (only possible when caller asks for <4 bytes):
			// advance past this one rune to guarantee forward progress.
			_, size := utf8.DecodeRune(b[offset:])
			if size > 0 && offset+size <= totalBytes {
				end = offset + size
			}
		}
	}
	nextOffset = end
	truncated = nextOffset < totalBytes
	return string(b[offset:end]), startOffset, totalBytes, nextOffset, truncated, nil
}

// HasSuccessfulExternalCheck reports whether the given intent has at least one
// non-error external check tool result recorded in activity (excluding verifier
// rows themselves).
func (d *DB) HasSuccessfulExternalCheck(ctx context.Context, expID, intentID int64) (bool, error) {
	if d == nil || expID <= 0 || intentID <= 0 {
		return false, nil
	}
	rows, err := d.QueryContext(ctx, `
SELECT DISTINCT COALESCE(tool, '')
FROM activity
WHERE exploration_id=$1
  AND node_id=$2
  AND kind='tool_result'
  AND is_error=false
  AND COALESCE(worker, '') <> $3
  AND COALESCE(tool, '') <> ''`, expID, intentID, FindingVerifierAgentKey)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var tool string
		if err := rows.Scan(&tool); err != nil {
			return false, err
		}
		if IsExternalCheckTool(tool) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// HasSuccessfulExternalCheck checks whether intentID in this exploration has at
// least one successful external tool result.
func (s *ExplorationStore) HasSuccessfulExternalCheck(ctx context.Context, intentID int64) (bool, error) {
	if s == nil {
		return false, nil
	}
	return s.db.HasSuccessfulExternalCheck(ctx, s.expID, intentID)
}

// ListIntentExternalActivities returns up to limit most recent external check
// tool_result records for (expID, intentID), paired with their matching
// tool_use inputs, ordered chronologically (oldest to newest).
func (d *DB) ListIntentExternalActivities(ctx context.Context, expID, intentID int64, limit int) ([]IntentExternalActivity, error) {
	if d == nil || expID <= 0 || intentID <= 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = DefaultFindingReviewActivitiesLimit
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, COALESCE(tool, ''), COALESCE(tool_use_id, ''), is_error,
       COALESCE(NULLIF(detail, ''), COALESCE(summary, '')), created_at
FROM activity
WHERE exploration_id=$1
  AND node_id=$2
  AND kind='tool_result'
  AND COALESCE(worker, '') <> $3
  AND COALESCE(tool, '') <> ''
ORDER BY id DESC`, expID, intentID, FindingVerifierAgentKey)
	if err != nil {
		return nil, err
	}
	var selected []IntentExternalActivity
	useIDs := make([]string, 0, limit)
	seenUseID := make(map[string]bool, limit)
	for rows.Next() {
		var item IntentExternalActivity
		if err := rows.Scan(&item.ResultActivityID, &item.Tool, &item.ToolUseID, &item.IsError, &item.Output, &item.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		if !IsExternalCheckTool(item.Tool) {
			continue
		}
		item.OutputBytes = len(item.Output)
		selected = append(selected, item)
		if item.ToolUseID != "" && !seenUseID[item.ToolUseID] {
			seenUseID[item.ToolUseID] = true
			useIDs = append(useIDs, item.ToolUseID)
		}
		if len(selected) >= limit {
			break
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if len(selected) == 0 {
		return nil, nil
	}

	// Reverse to chronological order (oldest -> newest).
	for i, j := 0, len(selected)-1; i < j; i, j = i+1, j-1 {
		selected[i], selected[j] = selected[j], selected[i]
	}

	if len(useIDs) > 0 {
		callRows, err := d.QueryContext(ctx, `
SELECT id, COALESCE(tool_use_id, ''), COALESCE(NULLIF(detail, ''), COALESCE(summary, ''))
FROM activity
WHERE exploration_id=$1
  AND node_id=$2
  AND kind='tool_use'
  AND COALESCE(worker, '') <> $3
  AND tool_use_id = ANY($4)
ORDER BY id ASC`, expID, intentID, FindingVerifierAgentKey, useIDs)
		if err != nil {
			return nil, err
		}
		type callInfo struct {
			id    int64
			input string
		}
		calls := make(map[string]callInfo, len(useIDs))
		for callRows.Next() {
			var cid int64
			var uid, input string
			if err := callRows.Scan(&cid, &uid, &input); err != nil {
				callRows.Close()
				return nil, err
			}
			if uid != "" {
				calls[uid] = callInfo{id: cid, input: input}
			}
		}
		if err := callRows.Err(); err != nil {
			callRows.Close()
			return nil, err
		}
		callRows.Close()
		for i := range selected {
			if c, ok := calls[selected[i].ToolUseID]; ok {
				selected[i].CallActivityID = c.id
				selected[i].Input = c.input
			}
		}
	}
	return selected, nil
}

// ListIntentExternalActivities reads recent external tool activities for one intent.
func (s *ExplorationStore) ListIntentExternalActivities(ctx context.Context, intentID int64, limit int) ([]IntentExternalActivity, error) {
	if s == nil {
		return nil, nil
	}
	return s.db.ListIntentExternalActivities(ctx, s.expID, intentID, limit)
}

// ReadIntentActivityDetail reads one UTF-8-aligned byte page of an activity row
// strictly scoped to (expID, intentID) and excluding verifier self-records.
func (d *DB) ReadIntentActivityDetail(ctx context.Context, expID, intentID, activityID int64, offset, maxBytes int) (*ActivityDetailChunk, error) {
	if d == nil || expID <= 0 || intentID <= 0 || activityID <= 0 {
		return nil, ErrActivityNotFound
	}
	var chunk ActivityDetailChunk
	var raw string
	err := d.QueryRowContext(ctx, `
SELECT id, COALESCE(kind, ''), COALESCE(tool, ''), is_error,
       COALESCE(NULLIF(detail, ''), COALESCE(summary, ''))
FROM activity
WHERE exploration_id=$1
  AND node_id=$2
  AND id=$3
  AND COALESCE(worker, '') <> $4`, expID, intentID, activityID, FindingVerifierAgentKey).
		Scan(&chunk.ActivityID, &chunk.Kind, &chunk.Tool, &chunk.IsError, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrActivityNotFound
	}
	if err != nil {
		return nil, err
	}
	content, startOffset, total, nextOffset, truncated, err := SliceUTF8Chunk(raw, offset, maxBytes)
	if err != nil {
		return nil, err
	}
	chunk.Content = content
	chunk.Offset = startOffset
	chunk.NextOffset = nextOffset
	chunk.TotalBytes = total
	chunk.Truncated = truncated
	return &chunk, nil
}

// ReadIntentActivityDetail reads a paginated raw chunk of one activity row in this exploration.
func (s *ExplorationStore) ReadIntentActivityDetail(ctx context.Context, intentID, activityID int64, offset, maxBytes int) (*ActivityDetailChunk, error) {
	if s == nil {
		return nil, ErrActivityNotFound
	}
	return s.db.ReadIntentActivityDetail(ctx, s.expID, intentID, activityID, offset, maxBytes)
}

// ProveGoal atomically verifies the goal and evidence node, rejects findings
// marked false_positive in the findings table, links evidence --proves--> goal,
// marks the goal met, and reports whether all goals in this exploration are now met.
func (s *ExplorationStore) ProveGoal(ctx context.Context, goalID, evidenceID int64) (allMet bool, totalGoals int, err error) {
	if s == nil || s.db == nil {
		return false, 0, ErrInvalidGoalNode
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, err
	}
	defer tx.Rollback()

	var goalKind string
	if err := tx.QueryRowContext(ctx, `
SELECT kind FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2
FOR UPDATE`, goalID, s.expID).Scan(&goalKind); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, 0, ErrInvalidGoalNode
		}
		return false, 0, err
	}
	if goalKind != KindGoal {
		return false, 0, ErrInvalidGoalNode
	}

	var evKind string
	err = tx.QueryRowContext(ctx, `
SELECT n.kind
FROM exploration_nodes n
WHERE n.id=$1
  AND (
    n.exploration_id=$2
    OR EXISTS (
      SELECT 1
      FROM tasks cur
      JOIN task_relations rel ON rel.task_id=cur.id
      JOIN tasks src ON src.id=rel.source_task_id
      WHERE cur.exploration_id=$2
        AND cur.deleted_at IS NULL
        AND src.deleted_at IS NULL
        AND src.exploration_id=n.exploration_id
    )
  )`, evidenceID, s.expID).Scan(&evKind)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, ErrInvalidEvidenceNode
	}
	if err != nil {
		return false, 0, err
	}
	if evKind != KindFact && evKind != KindFinding {
		return false, 0, ErrInvalidEvidenceNode
	}

	if evKind == KindFinding {
		rows, err := tx.QueryContext(ctx, `SELECT COALESCE(status, 'pending') FROM findings WHERE node_id=$1 FOR SHARE`, evidenceID)
		if err != nil {
			return false, 0, err
		}
		for rows.Next() {
			var status string
			if err := rows.Scan(&status); err != nil {
				rows.Close()
				return false, 0, err
			}
			if status == FindingFalsePositive {
				rows.Close()
				return false, 0, ErrFindingFalsePositive
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return false, 0, err
		}
		rows.Close()
	}

	if _, err := tx.ExecContext(ctx, `
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1, $2, $3, $4)
ON CONFLICT DO NOTHING`, s.expID, evidenceID, RelProves, goalID); err != nil {
		return false, 0, err
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE exploration_nodes
SET state='met', content_version=content_version+1
WHERE id=$1 AND exploration_id=$2 AND kind='goal'`, goalID, s.expID); err != nil {
		return false, 0, err
	}

	var unmet int
	if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*), COUNT(*) FILTER (WHERE state <> 'met')
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='goal'`, s.expID).Scan(&totalGoals, &unmet); err != nil {
		return false, 0, err
	}
	if err := tx.Commit(); err != nil {
		return false, 0, err
	}
	return totalGoals > 0 && unmet == 0, totalGoals, nil
}
