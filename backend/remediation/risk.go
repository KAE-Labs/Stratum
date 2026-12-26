// Package remediation implements the agentic-remediation workflow:
// generate a structured proposal → explicit approval (with step-up for
// destructive risk) → execute via SSH → capture output → audit everything.
//
// SAFETY GUARANTEES (enforced here and in the API layer):
//   - Auto-execution is impossible: generate and execute are distinct operations
//     separated by an explicit approval stored in the DB.
//   - Risk is classified by a POSITIVE low-risk allowlist (not a denylist):
//     anything not recognized as safe defaults to High. Any non-low-risk
//     proposal requires TOTP step-up before the execute endpoint proceeds
//     (enforced by the handler via requireStepUp); destructive also needs admin.
//   - All state transitions are written to the activity log.
//   - Secret material is never included in proposal commands or log detail.
package remediation

import (
	"path"
	"regexp"
	"strings"
	"unicode"
)

// Risk levels, ordered least to most dangerous.
const (
	RiskLow         = "low"
	RiskMedium      = "medium"
	RiskHigh        = "high"
	RiskDestructive = "destructive"
)

// Status values for a proposal's lifecycle.
const (
	StatusProposed = "proposed"
	StatusApproved = "approved"
	StatusRejected = "rejected"
	StatusExecuted = "executed"
	StatusFailed   = "failed"
)

// Source values indicating what generated the proposal.
const (
	SourceDiagnostic = "diagnostic"
	SourceRunbook    = "runbook"
	SourceAI         = "ai"
)

// ci compiles a case-insensitive pattern. All command classification is
// case-insensitive so that e.g. `RM -RF` cannot evade the denylist.
func ci(pat string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + pat) }

// shellMetacharacters matches command separators / substitution that allow an
// approved-looking command to chain into an arbitrary one (`; rm -rf /`,
// `... | sh`, "$(curl evil)", backtick substitution). We cannot statically
// reason about what such a command does, so it fails safe to RiskDestructive.
var shellMetacharacters = regexp.MustCompile("[;&|`\\r\\n]|\\$\\(")

// sensitivePath matches references to system paths where any mutation is
// high-blast-radius. Combined with a mutating verb this escalates to
// RiskDestructive (see classifyOne).
var sensitivePath = ci(`(^|\s)/(etc|boot|usr|bin|sbin|lib|lib64|dev|sys|proc|root|var/lib|var/log|var/run|run)(/|\s|$)|\s/(\s|$)`)

// mutatingVerb matches commands that write/alter state (as opposed to read-only
// inspection). Used only to decide whether a sensitivePath reference is risky.
var mutatingVerb = ci(`\b(rm|mv|cp|ln|chmod|chown|chattr|setfacl|tee|truncate|install|mkdir|rmdir|sed\s+-i|dd|mkfs|mount|umount|systemctl|service)\b|>>?`)

// destructivePatterns are compiled once: a command matching any of these is
// classified as RiskDestructive regardless of other signals.
var destructivePatterns = []*regexp.Regexp{
	// Destructive filesystem ops (long- and short-flag forms)
	ci(`\brm\s+(-[a-z]*r|--recursive|--force.*-[a-z]*f)`), // rm -rf, rm -r, rm --recursive
	ci(`\brm\s+-[a-z]*f`),                                 // rm -f / -fr
	ci(`\bchmod\s+(-[a-z]*R|--recursive)`),                // chmod -R / --recursive
	ci(`\bchown\s+(-[a-z]*R|--recursive)`),                // chown -R / --recursive
	ci(`\bfind\b.*\s(-delete|-exec)\b`),                   // find ... -delete / -exec
	ci(`\bdd\b`),                                          // dd (disk write)
	ci(`\bmkfs`),                                          // mkfs / mkfs.ext4 (format)
	ci(`\bfdisk\b`), ci(`\bparted\b`), ci(`\bwipefs\b`),
	ci(`\bshred\b`), ci(`\btruncate\b`),
	ci(`>\s*/dev/`),                  // redirect into a device
	ci(`\bmv\b.*\s/dev/`),            // mv onto a device path
	ci(`\bshutdown\b`), ci(`\breboot\b`), ci(`\bpoweroff\b`), ci(`\bhalt\b`),
	ci(`\binit\s+[06]\b`),                                       // init 0 / init 6
	ci(`\bsystemctl\s+(isolate|halt|poweroff|reboot|kexec)\b`), // power-state systemd verbs
	ci(`\bkillall\b`),
}

// lowRiskAllowlist is a POSITIVE allowlist. Only a command matching one of these
// (and passing every check in isLowRisk) is classified RiskLow and allowed to
// skip step-up / run autonomously. This is the deliberate inverse of a denylist:
// a denylist is bypassable by construction — `./wipe.sh`, `ansible-playbook
// teardown.yml`, and `python3 -c "shutil.rmtree(...)"` all look benign — so
// anything NOT positively recognized as safe defaults to RiskHigh and requires
// step-up.
//
// Patterns match the WHOLE command wherever the tool has a mode that writes
// state or runs another program (env CMD, hostname NAME, date -s, ss -K), so a
// safe-looking first word is never enough on its own.
var lowRiskAllowlist = []*regexp.Regexp{
	// Reversible container lifecycle.
	ci(`^docker\s+(restart|start|stop|unpause|pause)\s+\S`),
	ci(`^docker\s+compose\s+(restart|start|stop)\b`),
	// Read-only docker inspection.
	ci(`^docker\s+(ps|logs|inspect|stats|top|events|version|info|port|images)\b`),
	ci(`^docker\s+(image\s+ls|compose\s+(ps|logs|top))\b`),
	// Reversible single-service restart. Unit names only — no paths.
	ci(`^systemctl\s+restart\s+[\w@:.-]+$`),
	ci(`^service\s+[\w@:.-]+\s+restart$`),
	// Read-only status / inspection that takes no file operands.
	ci(`^(uptime|whoami|pwd|true|free|id|uname)(\s+-{0,2}[\w-]+)*$`),
	ci(`^(env|printenv)$`),
	ci(`^hostname(\s+-[fsid])?$`),
	ci(`^date(\s+-u)?(\s+\+[%\w:-]+)?$`),
	ci(`^ps(\s+(axf?|auxf?|-[eafl]+))?$`),
	ci(`^ss(\s+-[tulnpaeimsohr46]+)*$`),
	ci(`^netstat(\s+-[a-z]+)*$`),
	ci(`^echo\s`),
}

// unitTarget matches systemd targets. Restarting one (reboot.target,
// rescue.target) changes the state of the whole host, not a single service.
var unitTarget = ci(`\.target$`)

// flagCheckedCommands are read-only tools that also have state-changing flags
// (e.g. journalctl --vacuum-size). They are low-risk only when every flag used
// is on the safe list; getopt accepts abbreviated long flags, so listing the
// unsafe ones instead would not hold.
var flagCheckedCommands = ci(`^(journalctl|systemctl\s+(status|is-active|is-enabled|list-units|list-timers|show))(\s|$)`)

var safeInspectFlag = regexp.MustCompile(`^(-[abeklqrx]+|-n\d*|-[optuSU]|--(no-pager|unit|lines|since|until|priority|output|identifier|boot|dmesg|reverse|all|full|failed|type|state|property|quiet))$`)

// fileReadCommands read or list the paths they are given.
var fileReadCommands = ci(`^(cat|ls|stat|head|tail|wc|df|du|getfacl|lsblk|findmnt)(\s|$)`)

// safeFileOperand limits what may follow a fileReadCommand: absolute paths,
// flags without an embedded path, and counts/format strings. A relative path
// would resolve against the SSH user's home directory, which is often /root.
var safeFileOperand = regexp.MustCompile(`^(/\S*|-[^/]*|=|\d+[kKmMgG]?|%\S*)$`)

// privatePath matches locations and names likely to hold credentials: home
// directories, dotfiles, and key/secret files.
var privatePath = ci(`(^|\s)/home(/|\s|$)|(^|[\s/])\.[^\s/]|/id_(rsa|dsa|ecdsa|ed25519)|\.(pem|key|p12|pfx|env|kdbx)(\s|$)|secret|credential|passw(or)?d|shadow|token`)

// unsafeShellChars are characters the shell expands, redirects on, or uses to
// hide other characters. A command using any of them is never low-risk.
const unsafeShellChars = "\\$<>()*?[]~!"

// normalize rewrites a command the way the shell would read it, so quoting and
// redundant slashes cannot hide a path or verb from the patterns above:
// `cat '/etc/shadow'`, `cat //etc/shadow` and `echo x >/etc/y` all expose the
// path as a separate word.
func normalize(cmd string) string {
	r := strings.NewReplacer("'", "", `"`, "", `\`, "", ">", " > ", "<", " < ", "=", " = ")
	words := strings.Fields(r.Replace(cmd))
	for i, w := range words {
		if strings.Contains(w, "/") {
			words[i] = path.Clean(w)
		}
	}
	return strings.Join(words, " ")
}

// ClassifyRisk returns the highest risk level across all commands.
// This is authoritative: the API handler and tests verify that destructive
// commands are classified correctly and trigger step-up enforcement.
func ClassifyRisk(commands []string) string {
	worst := RiskLow
	for _, cmd := range commands {
		r := classifyOne(strings.TrimSpace(cmd))
		if riskRank(r) > riskRank(worst) {
			worst = r
		}
	}
	return worst
}

// isInert reports whether a command does nothing: it is empty or a single-line
// comment. A comment that spans lines is not inert, because everything after the
// line break is executed.
func isInert(cmd string) bool {
	cmd = strings.TrimSpace(cmd)
	return cmd == "" || (strings.HasPrefix(cmd, "#") && !strings.ContainsAny(cmd, "\r\n"))
}

// selfContained reports whether every quote is closed and the command does not
// end in a line continuation.
func selfContained(cmd string) bool {
	var quote rune
	escaped := false
	for _, r := range cmd {
		switch {
		case escaped:
			escaped = false
		case r == '\\' && quote != '\'':
			escaped = true
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
		}
	}
	return quote == 0 && !escaped
}

func classifyOne(cmd string) string {
	// Fail-safe: a command we cannot statically analyze (it chains or
	// substitutes other commands) is treated as destructive. This is the
	// primary defense against denylist evasion like `echo ok; rm -rf /`.
	//
	// Comments are inert because buildScript never sends them to the shell.
	if isInert(cmd) {
		return RiskLow
	}
	// Commands run as one script, so one that leaves a quote or line open would
	// change how the next is read. Each must stand on its own.
	if shellMetacharacters.MatchString(cmd) || !selfContained(cmd) {
		return RiskDestructive
	}
	norm := normalize(cmd)
	for _, p := range destructivePatterns {
		if p.MatchString(cmd) || p.MatchString(norm) {
			return RiskDestructive
		}
	}
	// A mutating verb aimed at a system path is destructive even if the verb
	// itself is otherwise only high-risk (e.g. `chmod 600 /etc/shadow`).
	if mutatingVerb.MatchString(norm) && sensitivePath.MatchString(norm) {
		return RiskDestructive
	}
	// Defense-in-depth: only positively-allowlisted, non-sensitive commands are
	// Low. Everything else — unknown scripts, interpreters, ansible, opaque
	// binaries — defaults to High and therefore requires step-up. We never infer
	// safety from the mere ABSENCE of a denylist match.
	if isLowRisk(cmd, norm) {
		return RiskLow
	}
	return RiskHigh
}

// isLowRisk reports whether a command is on the positive low-risk allowlist and
// does not reference a sensitive system path. A command touching /etc, /boot,
// /dev, etc. is never auto-safe even when read-only (e.g. `cat /etc/shadow`).
// raw is the command as submitted; norm is normalize(raw).
func isLowRisk(raw, norm string) bool {
	if norm == "" || strings.ContainsAny(raw, unsafeShellChars) || sensitivePath.MatchString(norm) {
		return false
	}
	for _, r := range raw {
		if r != ' ' && r != '\t' && !unicode.IsGraphic(r) {
			return false
		}
	}
	args := strings.Fields(norm)[1:]
	switch {
	case fileReadCommands.MatchString(norm):
		if strings.ContainsAny(raw, "{}") || privatePath.MatchString(norm) {
			return false
		}
		return allMatch(args, safeFileOperand)
	case flagCheckedCommands.MatchString(norm):
		for _, a := range args {
			if strings.Contains(a, "/") || (strings.HasPrefix(a, "-") && !safeInspectFlag.MatchString(a)) {
				return false
			}
		}
		return true
	}
	if unitTarget.MatchString(norm) {
		return false
	}
	for _, p := range lowRiskAllowlist {
		if p.MatchString(norm) {
			return true
		}
	}
	return false
}

func allMatch(words []string, re *regexp.Regexp) bool {
	for _, w := range words {
		if !re.MatchString(w) {
			return false
		}
	}
	return true
}

func riskRank(r string) int {
	switch r {
	case RiskLow:
		return 1
	case RiskMedium:
		return 2
	case RiskHigh:
		return 3
	case RiskDestructive:
		return 4
	default:
		return 0
	}
}

// RequiresStepUp returns true for any command not positively classified as
// low-risk. TOTP step-up is required before executing Medium, High, or
// Destructive proposals; only allowlisted Low-risk commands skip it. This is
// the policy half of the defense-in-depth model: we gate on the absence of a
// positive safe-classification, not on the presence of a known-bad pattern.
func RequiresStepUp(riskLevel string) bool {
	return riskLevel != RiskLow
}
