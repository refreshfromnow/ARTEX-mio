package server

import (
	_ "embed"
	"encoding/json"
	"log"

	"github.com/Autumn-27/artex/agent"
)

//go:embed migrations/worker-pre-v4.json
var workerPreV4PromptJSON []byte

//go:embed migrations/worker-v4.json
var workerV4PromptJSON []byte

func loadWorkerPreV4Prompts() ([]string, error) {
	return loadHistoricalPrompts(workerPreV4PromptJSON)
}

func loadAllHistoricalWorkerPrompts() ([]string, error) {
	preV4, err := loadHistoricalPrompts(workerPreV4PromptJSON)
	if err != nil {
		return nil, err
	}
	v4, err := loadHistoricalPrompts(workerV4PromptJSON)
	if err != nil {
		return nil, err
	}
	preChaining, err := loadHistoricalPrompts(workerPreChainingPromptJSON)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(preV4)+len(v4)+len(preChaining))
	out := make([]string, 0, len(preV4)+len(v4)+len(preChaining))
	for _, list := range [][]string{preV4, v4, preChaining} {
		for _, p := range list {
			norm := normalizePromptLF(p)
			if norm == "" || seen[norm] {
				continue
			}
			seen[norm] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// matchWorkerPreV4Prompt reports whether cur exact-matches one of the archived
// pre-v4 built-in worker prompts (CRLF-normalized). Used by reseedWorkerPrompt
// so old databases with custom worker prompts are never overwritten.
func matchWorkerPreV4Prompt(cur string) bool {
	hist, err := loadWorkerPreV4Prompts()
	if err != nil {
		return false
	}
	normCur := normalizePromptLF(cur)
	if normCur == "" {
		return false
	}
	for _, p := range hist {
		if normCur == normalizePromptLF(p) {
			return true
		}
	}
	return false
}

// seedFindingVerifierAgent ensures the built-in internal verifier agent row
// exists in PostgreSQL without overwriting user-edited fields (enabled,
// max_turns, run_seconds).
func (s *Server) seedFindingVerifierAgent() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	var agentID int64
	err := s.m.pg.QueryRow(`
INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, max_turns, run_seconds)
VALUES ($1, $2, $3, 'assistant', true, true, false, 0, 0)
ON CONFLICT (key) DO NOTHING
RETURNING id`,
		agent.VerifierAgentKey,
		"发现入库核验",
		"漏洞发现入库前独立质量复核员：以最小化只读复现或历史证据对照过滤误报，不通过通用对话入口运行。",
	).Scan(&agentID)
	if err == nil {
		// Row was freshly inserted; invalidate any prior negative cache entry.
		s.m.pg.InvalidateAgentCache(agent.VerifierAgentKey)
	} else {
		// Row already existed (sql.ErrNoRows from DO NOTHING) or lookup fallback.
		a, lookupErr := s.m.pg.GetAgentByKey(agent.VerifierAgentKey)
		if lookupErr != nil || a == nil {
			if lookupErr != nil {
				log.Printf("[verifier] ensure builtin agent failed: %v", lookupErr)
			}
			return
		}
		agentID = a.ID
	}
	if agentID > 0 {
		_, _ = s.m.pg.Exec(`
INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
VALUES ($1, 'Mode', '当前核验模式（active 或 readonly）', 'active', 'runtime')
ON CONFLICT (agent_id, var_name) DO UPDATE
  SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`, agentID)
	}
}

// seedFindingVerifierDefaults idempotently seeds the verifier's default prompt,
// binds read-only traffic tools to verifier once, ensures report_finding marks
// evidence required in existing DBs, and upgrades worker's prompt ONLY when it
// exact-matches an archived built-in default (never overwriting user edits).
func (s *Server) seedFindingVerifierDefaults() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.seedFindingVerifierAgent()
	if va, err := s.m.pg.GetAgentByKey(agent.VerifierAgentKey); err == nil && va != nil {
		if err := s.m.pg.SeedPromptIfEmpty(va.ID, agent.VerifierDefaultPrompt); err != nil {
			log.Printf("[verifier] seed prompt failed: %v", err)
		}
	}

	const toolsFlag = "finding_verifier_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(toolsFlag); v != "true" {
		if err := s.m.pg.AddAgentToToolBinding(agent.VerifierAgentKey, []string{"traffic_search", "traffic_get", "traffic_blob"}); err != nil {
			log.Printf("[verifier] bind traffic tools failed: %v", err)
		} else if err := s.upgradeReportFindingEvidenceRequired(); err != nil {
			log.Printf("[verifier] upgrade report_finding schema required failed: %v", err)
		} else {
			_ = s.m.pg.SetSetting(toolsFlag, "true")
		}
	}

	const promptFlag = "worker_prompt_finding_review_v1"
	if v, _, _ := s.m.pg.GetSetting(promptFlag); v == "true" {
		return
	}
	workerHistory, err := loadAllHistoricalWorkerPrompts()
	if err != nil {
		log.Printf("[prompts] 读取 worker 历史默认提示词失败: %v", err)
		return
	}
	latestWorker := agent.BuiltinPromptSeeds()["worker"]
	if latestWorker == "" {
		return
	}
	wa, err := s.m.pg.GetAgentByKey("worker")
	if err != nil {
		log.Printf("[prompts] 查询 agent worker 失败: %v", err)
		return
	}
	if wa != nil {
		cur, err := s.m.pg.CurrentPrompt(wa.ID)
		if err != nil {
			log.Printf("[prompts] 读取 worker 当前提示词失败: %v", err)
			return
		}
		if shouldUpgradePrompt(cur, latestWorker, workerHistory) {
			if _, err := s.m.pg.SavePrompt(wa.ID, latestWorker, "内置默认升级（发现入库独立核验）", "system"); err != nil {
				log.Printf("[prompts] 升级 worker 提示词失败: %v", err)
				return
			}
			log.Printf("[prompts] 已安全升级 worker 内置默认提示词（发现入库独立核验）")
		}
	}
	_ = s.m.pg.SetSetting(promptFlag, "true")
}

// upgradeReportFindingEvidenceRequired adds "evidence" to report_finding's
// schema.required array on existing databases while preserving any custom
// description, properties, or agent bindings.
func (s *Server) upgradeReportFindingEvidenceRequired() error {
	row, err := s.m.pg.GetTool("report_finding")
	if err != nil || row == nil || !row.System {
		return err
	}
	var schema map[string]any
	if err := json.Unmarshal(row.Schema, &schema); err != nil || schema == nil {
		return nil
	}
	var req []any
	if existing, ok := schema["required"].([]any); ok {
		for _, item := range existing {
			if str, ok := item.(string); ok && str == "evidence" {
				return nil
			}
		}
		req = append(req, existing...)
	}
	req = append(req, "evidence")
	schema["required"] = req
	raw, err := json.Marshal(schema)
	if err != nil {
		return err
	}
	_, err = s.m.pg.Exec(`UPDATE tools SET schema=$1::jsonb, updated_at=now() WHERE key='report_finding' AND system AND schema=$2::jsonb`,
		string(raw), string(row.Schema))
	return err
}
