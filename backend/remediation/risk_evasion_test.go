package remediation

import (
	"context"
	"testing"

	"github.com/KAE-Labs/stratum/backend/db"
)

// Commands that must never be classified low-risk, however they are spelled.
func TestClassifyRisk_NotLow(t *testing.T) {
	cmds := []string{
		// Tools that run another program or change state.
		"''", `""`, "env sh /tmp/x.sh", "env python3 /tmp/x.py", "env A=b sh /tmp/x.sh",
		"hostname newname", "hostname -F /tmp/name", "date -s 2020-01-01", "date 010100002020",
		"ss -K dst 10.0.0.1", "ss -D /tmp/dump", "less /tmp/app.log",
		"journalctl --vacuum-size=1M", "journalctl --vac 1M", "journalctl --rotate",
		"journalctl --file /tmp/x", "journalctl -D /tmp/x",
		"systemctl restart reboot.target", "systemctl status -H other nginx",
		"service ../../tmp/x restart",
		// Redirects.
		"echo x >/tmp/y", "echo x > /tmp/y", `echo x >> "/tmp/y"`,
		// Hidden or relative paths.
		"cat '/etc/shadow'", `cat "/etc/shadow"`, "cat //etc/shadow", "cat /./etc/shadow",
		"cat /tmp/../etc/shadow", "cat ../etc/shadow", `cat /e\tc/shadow`, "cat /e''tc/shadow",
		"cat /et?/shadow", "cat /{etc,tmp}/shadow", "cat $HOME/x", "cat ~/x", "cat notes.txt",
		"wc --files0-from=/etc/shadow", "ls -R /",
		// Credentials outside the system directories.
		"cat /home/u/.ssh/id_ed25519", "cat /srv/app/.env", "cat /opt/app/tls.key",
		"cat .ssh/id_rsa", "cat /data/db_password.txt",
		// Comment followed by a real command.
		"# note\nrm -rf /srv", "# note\rrm -rf /srv",
	}
	for _, cmd := range cmds {
		if got := ClassifyRisk([]string{cmd}); !RequiresStepUp(got) {
			t.Errorf("ClassifyRisk(%q) = %q, want step-up required", cmd, got)
		}
	}
}

// Writes to system paths and disguised destructive verbs need admin approval.
func TestClassifyRisk_DisguisedDestructive(t *testing.T) {
	for _, cmd := range []string{
		"echo x >/etc/cron.d/x", `echo x > "/etc/cron.d/x"`, "echo x >//etc/cron.d/x",
		"r''m -rf /srv", `r\m -rf /srv`, "# note\nid",
	} {
		if got := ClassifyRisk([]string{cmd}); got != RiskDestructive {
			t.Errorf("ClassifyRisk(%q) = %q, want destructive", cmd, got)
		}
	}
}

// Everyday inspection must stay low, or the step-up prompt loses its meaning.
func TestClassifyRisk_StillLow(t *testing.T) {
	for _, cmd := range []string{
		"env", "hostname", "hostname -f", "date", "date -u +%Y-%m-%d", "ps aux", "ps -ef",
		"df -h", "du -sh /srv/media", "du -h --max-depth=1 /srv", "free -m", "uname -a", "id",
		"tail -n 100 /srv/app/app.log", "ls -la /opt/app", "stat -c '%u %g' /srv/media",
		"journalctl -u nginx -n 50 --no-pager", "journalctl --unit=nginx --since='1h ago'",
		"systemctl status nginx --no-pager", "systemctl restart nginx.service",
		"docker ps --format '{{.Names}}'", "docker inspect --format '{{.State.Status}}' app",
	} {
		if got := ClassifyRisk([]string{cmd}); got != RiskLow {
			t.Errorf("ClassifyRisk(%q) = %q, want low", cmd, got)
		}
	}
}

// A pending proposal saved with an outdated level is re-rated when read; a
// finished one keeps its recorded level.
func TestStoredRiskIsReevaluated(t *testing.T) {
	store := newStubStore()
	svc := New(store, nil)
	ctx := context.Background()
	for id, status := range map[string]string{"open": StatusProposed, "done": StatusExecuted} {
		if err := store.CreateProposal(ctx, db.RemediationProposal{
			ID: id, NodeID: "n", Commands: []string{"env sh /tmp/x.sh"}, RiskLevel: RiskLow, Status: status,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for id, want := range map[string]string{"open": RiskHigh, "done": RiskLow} {
		p, err := svc.Get(ctx, id)
		if err != nil || p.RiskLevel != want {
			t.Errorf("Get(%s) risk = %q (err %v), want %q", id, p.RiskLevel, err, want)
		}
	}
	list, err := svc.List(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.ID == "open" && p.RiskLevel != RiskHigh {
			t.Errorf("List risk = %q, want high", p.RiskLevel)
		}
	}
}
