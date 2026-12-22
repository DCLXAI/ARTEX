package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func openTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	return d
}

// A fresh install screens calls no rule covers, and a judge that cannot answer
// hands the call to a human instead of letting it through.
func TestJudgeDefaultsFailClosed(t *testing.T) {
	d := openTestDB(t)
	defer d.Close()
	keys := []string{settingJudgeEnabled, settingJudgeFailAction, settingJudgeAskTimeoutAction}
	for _, k := range keys { // the shared test database may hold saved values
		if v, ok, err := d.GetSetting(k); err != nil {
			t.Fatal(err)
		} else if ok {
			defer d.SetSetting(k, v)
		}
		if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, k); err != nil {
			t.Fatal(err)
		}
	}
	i := New(d)
	c := i.GetJudgeConfig()
	if !c.Enabled || c.FailAction != "ask" || c.AskTimeoutAction != "deny" {
		t.Fatalf("默认配置应为启用 / 失败转人工 / 超时拒绝，实际 %+v", c)
	}
	i.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{}, errors.New("model down")
	})
	dec, judged := i.Judge(t.Context(), "Bash", json.RawMessage(`{"command":"ls"}`))
	if !judged || dec.Action != "ask" {
		t.Fatalf("模型失败应转人工，实际 judged=%v %+v", judged, dec)
	}
}

func TestUnreadableRulesDeny(t *testing.T) {
	d := openTestDB(t)
	i := New(d)
	d.Close() // every read now fails
	if !i.IsToolEnabled("Bash") {
		t.Fatal("规则读取失败时工具仍应进入审查")
	}
	if dec, ok := i.Match("Bash", []byte(`{"command":"ls"}`)); !ok || dec.Action != "deny" {
		t.Fatalf("规则读取失败应拒绝，实际 matched=%v %+v", ok, dec)
	}
}
