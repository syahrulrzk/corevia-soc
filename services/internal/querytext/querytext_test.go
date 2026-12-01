package querytext

import "testing"

func TestSimple(t *testing.T) {
	for in, want := range map[string]string{
		`"failed password" OR "invalid user"`: `"failed password" | "invalid user"`,
		`ssh AND root`:                        `ssh + root`,
		`ssh NOT root`:                        `ssh -root`,
		`(a OR b) AND c`:                      `(a | b) + c`,
		`"login OR logout"`:                   `"login OR logout"`, // di dalam frasa tetap
		`error or warning`:                    `error or warning`,  // huruf kecil = kata biasa
		`ORACLE ANDROID`:                      `ORACLE ANDROID`,
		`-root | admin`:                       `-root | admin`,
	} {
		if got := Simple(in); got != want {
			t.Errorf("Simple(%q) = %q, mau %q", in, got, want)
		}
	}
}
