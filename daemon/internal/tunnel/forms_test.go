package tunnel

import "testing"

func TestMarkSecondFactor(t *testing.T) {
	main := []Field{
		{Name: "group_list", Type: "select"},
		{Name: "username", Type: "text"},
		{Name: "password", Label: "Password", Type: "password"},
		{Name: "secondary_password", Label: "Second Password", Type: "password"},
	}
	MarkSecondFactor(main, "main")
	if main[2].Secondary || !main[3].Secondary {
		t.Errorf("main form: password=%v second=%v, want false/true", main[2].Secondary, main[3].Secondary)
	}

	// A privacyIDEA / RADIUS challenge: one field, named "password", labelled "Answer".
	challenge := []Field{{Name: "password", Label: "Answer", Type: "password"}}
	MarkSecondFactor(challenge, "challenge")
	if !challenge[0].Secondary {
		t.Error("the challenge answer must not be treated as the account password")
	}
	// Same, even if the form id doesn't say "challenge".
	challenge = []Field{{Name: "password", Label: "Password", Type: "password"}}
	MarkSecondFactor(challenge, "main")
	if !challenge[0].Secondary {
		t.Error("a password-only follow-up form is a second factor")
	}
}
