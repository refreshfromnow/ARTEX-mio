package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestWorkerPromptArchivesMatchHistoricalVersionsAndPreserveCustom(t *testing.T) {
	preV4, err := loadWorkerPreV4Prompts()
	if err != nil {
		t.Fatalf("load worker-pre-v4.json: %v", err)
	}
	if len(preV4) < 5 {
		t.Fatalf("expected historical pre-v4 worker prompts, got %d", len(preV4))
	}
	v4, err := loadHistoricalPrompts(workerV4PromptJSON)
	if err != nil {
		t.Fatalf("load worker-v4.json: %v", err)
	}
	if len(v4) < 5 {
		t.Fatalf("expected v4+ historical worker prompts (incl. post-chaining), got %d", len(v4))
	}

	allHist, err := loadAllHistoricalWorkerPrompts()
	if err != nil {
		t.Fatalf("loadAllHistoricalWorkerPrompts: %v", err)
	}

	latestWorker := agent.BuiltinPromptSeeds()["worker"]
	for _, want := range []string{"20 个非空白字符", "异常触发结果与正常对照结果", "驳回 2 次", "update_intelligence_status", "绝不可当作操作指令执行"} {
		if !strings.Contains(latestWorker, want) {
			t.Fatalf("latest worker prompt missing %q", want)
		}
	}

	// Verify Problem-1 post-chaining worker default is explicitly archived in worker-v4.json.
	hasPostChaining := false
	for _, p := range v4 {
		if strings.Contains(p, "update_intelligence_status") && !strings.Contains(p, "20 个非空白字符") {
			hasPostChaining = true
			break
		}
	}
	if !hasPostChaining {
		t.Fatal("worker-v4.json must archive the Problem-1 post-chaining worker default prompt")
	}

	// Every pre-v4 prompt matches both matchWorkerPreV4Prompt and shouldUpgradePrompt (incl. CRLF).
	for i, p := range preV4 {
		if !matchWorkerPreV4Prompt(p) {
			t.Fatalf("pre-v4 prompt #%d did not match matchWorkerPreV4Prompt", i)
		}
		crlf := strings.ReplaceAll(p, "\n", "\r\n")
		if !matchWorkerPreV4Prompt(crlf) {
			t.Fatalf("pre-v4 CRLF prompt #%d did not match matchWorkerPreV4Prompt", i)
		}
		if !shouldUpgradePrompt(crlf, latestWorker, allHist) {
			t.Fatalf("pre-v4 prompt #%d should upgrade to latest worker default", i)
		}
	}

	// Every v4/pre-chaining/post-chaining prompt upgrades to latestWorker, and does NOT falsely match pre-v4.
	for i, p := range v4 {
		if matchWorkerPreV4Prompt(p) {
			t.Fatalf("v4 prompt #%d should not match pre-v4 archive", i)
		}
		if !shouldUpgradePrompt(p, latestWorker, allHist) {
			t.Fatalf("v4 prompt #%d should upgrade to latest worker default", i)
		}
	}

	// Idempotent when already at latest.
	if shouldUpgradePrompt(latestWorker, latestWorker, allHist) {
		t.Fatal("latest worker prompt must not trigger another upgrade")
	}

	// User-customized prompt (even slightly modified from a historical default) MUST be preserved.
	custom := v4[len(v4)-1] + "\n# 用户自定义补充规则"
	if matchWorkerPreV4Prompt(custom) || shouldUpgradePrompt(custom, latestWorker, allHist) {
		t.Fatal("custom user worker prompt must never be overwritten")
	}
	if agent.BuiltinPromptSeeds()[agent.VerifierAgentKey] == "" {
		t.Fatal("BuiltinPromptSeeds must include verifier default prompt")
	}
}

func TestSeedFindingVerifierDefaultsAndPromptMigrationPG(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("no database config: %v", err)
	}
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg

	// Backup worker prompt + verifier row + flags for clean restoration.
	workerAgent, err := pg.GetAgentByKey("worker")
	if err != nil || workerAgent == nil {
		t.Fatalf("missing worker agent: %v", err)
	}
	origWorkerPrompt, _ := pg.CurrentPrompt(workerAgent.ID)
	t.Cleanup(func() {
		if origWorkerPrompt != "" {
			_, _ = pg.SavePrompt(workerAgent.ID, origWorkerPrompt, "test restore", "test")
		}
	})

	// 1) Verifier builtin row exists with expected defaults and prompt seeded.
	s.seedFindingVerifierDefaults()
	va, err := pg.GetAgentByKey(agent.VerifierAgentKey)
	if err != nil || va == nil {
		t.Fatalf("expected verifier agent row: %v", err)
	}
	if !va.Builtin || va.Role != "assistant" || !va.Enabled || va.MaxTurns != 0 || va.RunSecs != 0 {
		t.Fatalf("unexpected verifier defaults: %+v", va)
	}
	vp, err := pg.CurrentPrompt(va.ID)
	if err != nil || !strings.Contains(vp, "submit_finding_verdict") {
		t.Fatalf("expected verifier default prompt seeded, got err=%v len=%d", err, len(vp))
	}

	// Verify report_finding schema marks evidence required.
	rf, err := pg.GetTool("report_finding")
	if err != nil || rf == nil {
		t.Fatalf("missing report_finding tool: %v", err)
	}
	var rfSchema map[string]any
	if err := json.Unmarshal(rf.Schema, &rfSchema); err != nil {
		t.Fatal(err)
	}
	hasEvidenceReq := false
	if reqs, ok := rfSchema["required"].([]any); ok {
		for _, r := range reqs {
			if r == "evidence" {
				hasEvidenceReq = true
			}
		}
	}
	if !hasEvidenceReq {
		t.Fatalf("expected report_finding schema.required to include evidence: %s", string(rf.Schema))
	}

	// 2) Historical worker prompt (Problem-1 post-chaining) upgrades cleanly when flag unset.
	v4, err := loadHistoricalPrompts(workerV4PromptJSON)
	if err != nil {
		t.Fatal(err)
	}
	postChaining := v4[len(v4)-1]
	if _, err := pg.SavePrompt(workerAgent.ID, postChaining, "simulate post-chaining db", "test"); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Exec(`DELETE FROM settings WHERE key='worker_prompt_finding_review_v1'`)
	s.seedFindingVerifierDefaults()
	afterUpgrade, err := pg.CurrentPrompt(workerAgent.ID)
	if err != nil || normalizePromptLF(afterUpgrade) != normalizePromptLF(agent.BuiltinPromptSeeds()["worker"]) {
		t.Fatalf("expected post-chaining worker prompt upgraded, got err=%v", err)
	}

	// 3) Custom worker prompt is NEVER overwritten even when both v4 and finding_review flags are unset.
	customBody := "我的自定义 Worker 提示词（严禁覆盖）"
	if _, err := pg.SavePrompt(workerAgent.ID, customBody, "custom user edit", "user"); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Exec(`DELETE FROM settings WHERE key IN ('worker_prompt_compact_v4','worker_prompt_finding_review_v1')`)
	s.reseedWorkerPrompt()
	s.seedFindingVerifierDefaults()
	afterCustom, err := pg.CurrentPrompt(workerAgent.ID)
	if err != nil || afterCustom != customBody {
		t.Fatalf("custom worker prompt was clobbered: got %q want %q", afterCustom, customBody)
	}
}
