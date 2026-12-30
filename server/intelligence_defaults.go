package server

import (
	_ "embed"
	"encoding/json"
	"log"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

//go:embed migrations/planner-pre-chaining.json
var plannerPreChainingPromptJSON []byte

//go:embed migrations/worker-pre-chaining.json
var workerPreChainingPromptJSON []byte

type historicalPromptArchive struct {
	Prompts []string `json:"prompts"`
}

func normalizePromptLF(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

func loadHistoricalPrompts(raw []byte) ([]string, error) {
	var a historicalPromptArchive
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, err
	}
	return a.Prompts, nil
}

// shouldUpgradePrompt returns true ONLY when current is non-empty, differs from
// latest, and exact-matches one of the recorded historical built-in defaults
// (after CRLF→LF normalization). Any user-customized prompt returns false so
// startup migrations never overwrite custom prompt text.
func shouldUpgradePrompt(current, latest string, historical []string) bool {
	cur := normalizePromptLF(current)
	lat := normalizePromptLF(latest)
	if cur == "" || lat == "" || cur == lat {
		return false
	}
	for _, old := range historical {
		if cur == normalizePromptLF(old) {
			return true
		}
	}
	return false
}

// upgradeIntelligenceChainingPrompts safely upgrades planner and worker prompts
// on existing databases whose current prompt exact-matches the historical
// built-in default before intelligence chaining. User-edited prompts are never
// overwritten. Guarded by a one-time settings flag (only written when all DB
// operations succeed so transient failures retry on next startup).
func (s *Server) upgradeIntelligenceChainingPrompts() {
	const flag = "intelligence_chaining_prompts_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	plannerHistory, err := loadHistoricalPrompts(plannerPreChainingPromptJSON)
	if err != nil {
		log.Printf("[prompts] 读取 planner 历史默认提示词失败: %v", err)
		return
	}
	workerHistory, err := loadHistoricalPrompts(workerPreChainingPromptJSON)
	if err != nil {
		log.Printf("[prompts] 读取 worker 历史默认提示词失败: %v", err)
		return
	}
	seeds := agent.BuiltinPromptSeeds()
	targets := []struct {
		key        string
		latest     string
		historical []string
	}{
		{key: "planner", latest: seeds["planner"], historical: plannerHistory},
		{key: "worker", latest: seeds["worker"], historical: workerHistory},
	}
	for _, tgt := range targets {
		if tgt.latest == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(tgt.key)
		if err != nil {
			log.Printf("[prompts] 查询 agent %s 失败: %v", tgt.key, err)
			return
		}
		if a == nil {
			continue
		}
		cur, err := s.m.pg.CurrentPrompt(a.ID)
		if err != nil {
			log.Printf("[prompts] 读取 %s 当前提示词失败: %v", tgt.key, err)
			return
		}
		if !shouldUpgradePrompt(cur, tgt.latest, tgt.historical) {
			continue
		}
		if _, err := s.m.pg.SavePrompt(a.ID, tgt.latest, "内置默认升级（任务情报与凭据联动）", "system"); err != nil {
			log.Printf("[prompts] 升级 %s 提示词失败: %v", tgt.key, err)
			return
		}
		log.Printf("[prompts] 已安全升级 %s 内置默认提示词（任务情报与凭据联动）", tgt.key)
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
