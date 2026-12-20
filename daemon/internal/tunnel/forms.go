package tunnel

import "strings"

var secondFactorWords = []string{
	"secondary", "second", "answer", "passcode", "otp", "token", "verification", "one-time", "one time", "code", "challenge",
}

func mentionsSecondFactor(s string) bool {
	s = strings.ToLower(s)
	for _, w := range secondFactorWords {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// MarkSecondFactor flags password fields that ask for a second factor rather than the
// account password. RADIUS challenges (privacyIDEA, RSA, Duo and the like) usually come as
// a separate form with a single password field, which the gateway often names "password"
// too. Treating that as the account password would fill in, or save, the wrong secret.
func MarkSecondFactor(fields []Field, authID string) {
	hasIdentity := false
	for _, f := range fields {
		if f.Type == "text" || f.Type == "select" {
			hasIdentity = true
		}
	}
	challengeForm := !hasIdentity || strings.Contains(strings.ToLower(authID), "challenge")
	for i := range fields {
		f := &fields[i]
		if f.Type != "password" || f.Secondary {
			continue
		}
		if challengeForm || mentionsSecondFactor(f.Name) || mentionsSecondFactor(f.Label) {
			f.Secondary = true
		}
	}
}
