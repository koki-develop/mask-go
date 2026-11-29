package mask

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The Supabase access token pattern: what it locates and what it leaves alone,
// written out case by case, and the reference its scan is held to.
//
// What every built-in shares — the convention its name follows, one value per
// accessor, usable spans, no false positive on prose, agreement with the
// reference below, masking that leaves nothing to find out of reach of what it
// redacted, concurrent use and a linear-time scan — is held to in
// builtins_test.go, which drives every built-in from one table rather than a set
// of tests apiece.
//
// The tokens written out below are made only of ordered characters: valid in
// shape, obviously not real. The body is 0123456789abcdef written twice and then
// as far as 7, which is the forty characters the vendor's own expression asks
// for, and it is written in lowercase because that expression admits nothing
// else. With the prefix in front it comes to forty-four characters, and with the
// marker of an OAuth issued token as well to fifty.

func Test_SupabaseAccessToken(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []Span
	}{
		{
			name: "a token on its own",
			src:  "sbp_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{0, 44}},
		},
		{
			name: "a token in an environment assignment",
			src:  "SUPABASE_ACCESS_TOKEN=sbp_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{22, 66}},
		},
		{
			// The optional group of the vendor's own expression: the same forty
			// characters behind six more of prefix, issued to an OAuth
			// application in a user's name and sent in the same header.
			name: "a token issued through oauth",
			src:  "sbp_oauth_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{0, 50}},
		},
		{
			// The count is read exactly, so what follows the forty-fourth
			// character is not part of the token and stays in the text.
			name: "a body run longer than the count is a token and what follows it",
			src:  "sbp_0123456789abcdef0123456789abcdef012345678",
			want: []Span{{0, 44}},
		},
		{
			name: "two tokens with nothing between them",
			src:  "sbp_0123456789abcdef0123456789abcdef01234567sbp_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{0, 44}, {44, 88}},
		},
		{
			// Three rather than two: the anchor standing at a token's first
			// character and nowhere else in one, which
			// Test_SupabaseAccessToken_noTokenBeginsInsideAnother holds in
			// general, holds however many are chained, not only for a pair.
			name: "three tokens with nothing between them",
			src:  "sbp_0123456789abcdef0123456789abcdef01234567sbp_0123456789abcdef0123456789abcdef01234567sbp_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{0, 44}, {44, 88}, {88, 132}},
		},
		{
			name: "an oauth token written straight after a personal one",
			src:  "sbp_0123456789abcdef0123456789abcdef01234567sbp_oauth_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{0, 44}, {44, 94}},
		},
		{
			// The candidate this scan resumes a byte along for. The prefix at
			// the front of the input opens a candidate whose body would have to
			// begin with the letter of the second prefix, which no body is
			// written with; the token is the one standing four characters in,
			// and a scan stepping over what it declined would never reach it.
			name: "a prefix in front of a token",
			src:  "sbp_sbp_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{4, 48}},
		},
		{
			// The count behind the marker is exact as well: a run one
			// character longer than the vendor's forty is a token with a
			// character left over, the same trade the personal form makes.
			name: "an oauth body run longer than the count is a token and what follows it",
			src:  "sbp_oauth_0123456789abcdef0123456789abcdef012345678",
			want: []Span{{0, 50}},
		},
		{
			// The candidate a declined oauth prefix stands in front of. The
			// outer sbp_oauth_ opens a candidate whose body would begin with
			// the s of the second marker, which no body carries, and the scan
			// advancing a byte rather than stepping over what it declined is
			// what reaches the token ten characters in.
			name: "an oauth prefix in front of an oauth token",
			src:  "sbp_oauth_sbp_oauth_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{10, 60}},
		},
		{
			// The same candidate, opened by the shorter prefix instead: sbp_
			// alone declines against the s of the marker behind it, and the
			// token four characters in is what the same advance reaches.
			name: "a prefix in front of an oauth token",
			src:  "sbp_sbp_oauth_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{4, 54}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := SupabaseAccessToken().Find(tt.src); !slices.Equal(got, tt.want) {
				t.Errorf("Find(%q) = %v, want %v", tt.src, got, tt.want)
			}
		})
	}
}

func Test_SupabaseAccessToken_noMatch(t *testing.T) {
	tests := []struct {
		name string
		src  string
	}{
		{
			name: "prefix alone",
			src:  "sbp_",
		},
		{
			name: "the prefix and the marker with no body behind them",
			src:  "sbp_oauth_",
		},
		{
			// Thirty-nine where the pattern asks for forty, which is what the
			// vendor's own tests reject on both forms.
			name: "a body one character short",
			src:  "sbp_0123456789abcdef0123456789abcdef0123456",
		},
		{
			name: "an oauth body one character short",
			src:  "sbp_oauth_0123456789abcdef0123456789abcdef0123456",
		},
		{
			// The alphabet is lowercase hexadecimal alone, and the vendor's
			// validator refuses an uppercase token with a test named for
			// refusing one.
			name: "an uppercase body",
			src:  "sbp_0123456789ABCDEF0123456789ABCDEF01234567",
		},
		{
			name: "an uppercase oauth body",
			src:  "sbp_oauth_0123456789ABCDEF0123456789ABCDEF01234567",
		},
		{
			// The letters a body may carry stop at f, which is what turns away
			// the run betterleaks needs an entropy floor to hold back.
			name: "a letter past f in the body",
			src:  "sbp_0123456789abcdefg123456789abcdef01234567",
		},
		{
			name: "a body of lowercase letters alone",
			src:  "sbp_abcdefghijklmnopqrstuvwxyzabcdefghijklmn",
		},
		{
			// Neither character base64url adds beyond the digits and the
			// letters is admitted, and the underscore is what the prefix itself
			// closes with.
			name: "an underscore inside the body",
			src:  "sbp_0123456789abcdef_123456789abcdef01234567",
		},
		{
			name: "a hyphen inside the body",
			src:  "sbp_0123456789abcdef-123456789abcdef01234567",
		},
		{
			name: "a token broken by a space",
			src:  "sbp_0123456789abcdef 123456789abcdef01234567",
		},
		{
			name: "a token broken by a line break",
			src:  "sbp_0123456789abcdef\n123456789abcdef01234567",
		},
		{
			// The letters a body may carry stop at f, and the very first
			// character of the body is where that rule is asked here rather
			// than in the middle of a run.
			name: "a letter past f at the first body character",
			src:  "sbp_g0123456789abcdef0123456789abcdef0123456",
		},
		{
			name: "an uppercase letter at the first body character of an oauth token",
			src:  "sbp_oauth_G123456789abcdef0123456789abcdef01234567",
		},
		{
			name: "a hyphen where the prefix carries its underscore",
			src:  "sbp-0123456789abcdef0123456789abcdef01234567",
		},
		{
			name: "the prefix without its closing underscore",
			src:  "sbp0123456789abcdef0123456789abcdef01234567",
		},
		{
			name: "an uppercase prefix",
			src:  "SBP_0123456789abcdef0123456789abcdef01234567",
		},
		{
			// The marker is read whole or not at all: what stands behind an
			// incomplete one is the letter it opens with, which no body carries.
			name: "the marker without its closing underscore",
			src:  "sbp_oauth0123456789abcdef0123456789abcdef01234567",
		},
		{
			name: "an uppercase marker",
			src:  "sbp_OAUTH_0123456789abcdef0123456789abcdef01234567",
		},
		{
			name: "the marker written twice",
			src:  "sbp_oauth_oauth_0123456789abcdef0123456789abcdef01234567",
		},
		{
			// Forty-four characters of the right shape opening with something
			// else. The prefix is the whole of the anchor.
			name: "a value of the right shape opening with no prefix",
			src:  "xxx_0123456789abcdef0123456789abcdef01234567",
		},
		{
			name: "plain prose",
			src:  "there is no credential in this sentence",
		},
		{
			// No word is spelled sbp, so no snake_case name reaches the prefix
			// however it is written.
			name: "a snake_case name whose segment is nearly the prefix",
			src:  "sb_0123456789abcdef0123456789abcdef01234567",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := SupabaseAccessToken().Find(tt.src); len(got) != 0 {
				t.Errorf("Find(%q) = %v, want no span", tt.src, got)
			}
		})
	}
}

func Test_SupabaseAccessToken_inContext(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "assignment",
			src:  "SUPABASE_ACCESS_TOKEN=sbp_0123456789abcdef0123456789abcdef01234567",
			want: "SUPABASE_ACCESS_TOKEN=********************************************",
		},
		{
			// How a token reaches the Management API, and how it reaches a log
			// line that echoed the header.
			name: "a bearer token header",
			src:  "Authorization: Bearer sbp_0123456789abcdef0123456789abcdef01234567",
			want: "Authorization: Bearer ********************************************",
		},
		{
			// The command the vendor's own documentation prints for a
			// non-interactive login.
			name: "a command line",
			src:  "supabase login --token sbp_0123456789abcdef0123456789abcdef01234567",
			want: "supabase login --token ********************************************",
		},
		{
			name: "a token in a curl invocation",
			src:  "curl -H 'Authorization: Bearer sbp_0123456789abcdef0123456789abcdef01234567' https://api.supabase.com/v1/projects",
			want: "curl -H 'Authorization: Bearer ********************************************' https://api.supabase.com/v1/projects",
		},
		{
			name: "an oauth token in a token exchange response",
			src:  `{"access_token":"sbp_oauth_0123456789abcdef0123456789abcdef01234567","token_type":"Bearer"}`,
			want: `{"access_token":"**************************************************","token_type":"Bearer"}`,
		},
		{
			name: "twice",
			src:  "sbp_0123456789abcdef0123456789abcdef01234567 sbp_oauth_0123456789abcdef0123456789abcdef01234567",
			want: "******************************************** **************************************************",
		},
	}

	m := New(WithPatterns(SupabaseAccessToken()))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := m.Mask(tt.src); got != tt.want {
				t.Errorf("Mask(%q) = %q, want %q", tt.src, got, tt.want)
			}
		})
	}
}

func Test_SupabaseAccessToken_nextToWordCharacters(t *testing.T) {
	// A word boundary either side of the pattern would not trim these matches
	// but drop them, letting the token through whole. The first of them is also
	// what the tightening the Slack and Stripe scans take would cost here, which
	// builtin_supabase_access_token.go weighs against what it would buy
	// — which, since no word closes on sbp, is nothing.
	tests := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "letter before",
			src:  "xsbp_0123456789abcdef0123456789abcdef01234567",
			want: "x********************************************",
		},
		{
			name: "underscore before",
			src:  "SUPABASE_TOKEN_sbp_0123456789abcdef0123456789abcdef01234567",
			want: "SUPABASE_TOKEN_********************************************",
		},
		{
			// The far side of the same choice, and the one that costs
			// something. A boundary behind the match would drop this token
			// rather than trim it; without one the forty-four characters
			// Supabase issued are redacted and the one written after them, which
			// is part of no credential, stays in the text.
			name: "a character of the body's class after",
			src:  "sbp_0123456789abcdef0123456789abcdef012345678",
			want: "********************************************8",
		},
		{
			// The same claim on the oauth form: a letter directly in front of
			// it is trimmed rather than dropped, exactly as in front of the
			// personal form above.
			name: "letter before an oauth token",
			src:  "xsbp_oauth_0123456789abcdef0123456789abcdef01234567",
			want: "x**************************************************",
		},
	}

	m := New(WithPatterns(SupabaseAccessToken()))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := m.Mask(tt.src); got != tt.want {
				t.Errorf("Mask(%q) = %q, want %q", tt.src, got, tt.want)
			}
		})
	}
}

func Test_SupabaseAccessToken_leavesWhatFollowsAlone(t *testing.T) {
	// A token is forty-four characters and no more, so what is written after one
	// stays whatever it is written in.
	tests := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "sentence",
			src:  "the token is sbp_0123456789abcdef0123456789abcdef01234567.",
			want: "the token is ********************************************.",
		},
		{
			name: "quoted",
			src:  `"sbp_0123456789abcdef0123456789abcdef01234567"`,
			want: `"********************************************"`,
		},
		{
			// The hyphen belongs to no body, so a hyphenated word written
			// against a token is left where it stands.
			name: "dashed word",
			src:  "sbp_0123456789abcdef0123456789abcdef01234567-suffix",
			want: "********************************************-suffix",
		},
		{
			// The underscore belongs to no body either, however much of the
			// format is written with one: the count is what ends a token, so an
			// underscored word against one is left where it stands as a
			// hyphenated one is.
			name: "underscored word",
			src:  "sbp_0123456789abcdef0123456789abcdef01234567_tail",
			want: "********************************************_tail",
		},
		{
			// A letter past f is not a body character, so a word written
			// against a token is not read into it.
			name: "word written against a token",
			src:  "sbp_0123456789abcdef0123456789abcdef01234567suffix",
			want: "********************************************suffix",
		},
		{
			// The same claim on the oauth form: fifty characters are
			// redacted and the one written after them, which is part of no
			// credential, stays in the text.
			name: "word written against an oauth token",
			src:  "sbp_oauth_0123456789abcdef0123456789abcdef01234567suffix",
			want: "**************************************************suffix",
		},
	}

	m := New(WithPatterns(SupabaseAccessToken()))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := m.Mask(tt.src); got != tt.want {
				t.Errorf("Mask(%q) = %q, want %q", tt.src, got, tt.want)
			}
		})
	}
}

func Test_SupabaseAccessToken_noTokenBeginsInsideAnother(t *testing.T) {
	// The claim builtin_supabase_access_token.go makes: the spans of this
	// pattern never overlap one another. It rests on one character. The letter
	// the prefix opens with is written nowhere else in a token — the marker does
	// not carry it and no body may — so the anchor stands at a token's first
	// character and at no other, and a candidate found inside a span is not a
	// thing this scan can be handed.
	//
	// That is what makes the byte the scan resumes at a choice rather than a
	// necessity for a candidate that became a token, and it is what the
	// paragraph on two tokens written together rests on. Neither is a claim one
	// input can state, so it is stated of the format first and then driven.
	if isSupabaseAccessTokenSecretByte(supabaseAccessTokenPrefix[0]) {
		t.Errorf("the prefix opens with %q, which a body may be written with, so a token can hold a prefix of its own",
			supabaseAccessTokenPrefix[0])
	}
	if strings.IndexByte(supabaseAccessTokenOAuthMarker, supabaseAccessTokenPrefix[0]) >= 0 {
		t.Errorf("the marker holds %q, which the prefix opens with, so an oauth token can hold a prefix of its own",
			supabaseAccessTokenPrefix[0])
	}

	// And driven, with every way one token can be written against another: at
	// the end of a body, where a body begins, and one character short of a body
	// so that the outer candidate is declined and the inner is all there is.
	body := "0123456789abcdef0123456789abcdef01234567"
	prefixes := []string{
		supabaseAccessTokenPrefix,
		supabaseAccessTokenPrefix + supabaseAccessTokenOAuthMarker,
	}
	p := SupabaseAccessToken()

	for _, outer := range prefixes {
		for _, inner := range prefixes {
			for _, src := range []string{
				outer + body + inner + body,
				outer + inner + body,
				outer + body[:len(body)-1] + inner + body,
				outer + body + "_" + inner + body,
			} {
				spans, _ := p.Find(src)
				for i, got := range spans {
					if i > 0 && got.Start < spans[i-1].End {
						t.Errorf("Find(%q) = %v, which holds two values overlapping", src, spans)
						break
					}
				}
			}
		}
	}
}

func Test_SupabaseAccessToken_aDigestBehindThePrefix(t *testing.T) {
	// The collision a prefix invites, and the one this format pays for where the
	// Grafana one rules it out. There the character thirty-two past the prefix
	// has to be the underscore dividing a secret from its checksum and no digest
	// holds one; here there is nothing behind the prefix but the run, and forty
	// lowercase hexadecimal characters are a SHA-1 as readily as a token.
	//
	// Redacting one is right for the reason the count is read at all: the prefix
	// and forty lowercase hexadecimal digits are the vendor's format exactly, so
	// nothing is left in the text to tell the two apart, and declining the run
	// would decline every token Supabase ever issued. What the count does still
	// rule out is the digest of another width — an MD5 is thirty-two where a
	// token asks for forty — and a SHA-256 is read as the token its first forty
	// characters are with the rest left where it was written, which is the trade
	// every exact count here makes.
	tests := []struct {
		name string
		src  string
		want []Span
	}{
		{
			name: "a sha-1 behind the prefix",
			src:  "sbp_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{0, 44}},
		},
		{
			name: "a sha-256 behind the prefix",
			src:  "sbp_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			want: []Span{{0, 44}},
		},
		{
			name: "an md5 behind the prefix",
			src:  "sbp_0123456789abcdef0123456789abcdef",
		},
		{
			// A digest carries no underscore, so it holds no prefix to be found
			// at however long it runs.
			name: "a digest on its own",
			src:  "0123456789abcdef0123456789abcdef01234567",
		},
		{
			name: "a digest in a commit line",
			src:  "commit 0123456789abcdef0123456789abcdef01234567",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := SupabaseAccessToken().Find(tt.src); !slices.Equal(got, tt.want) {
				t.Errorf("Find(%q) = %v, want %v", tt.src, got, tt.want)
			}
		})
	}
}

func Test_SupabaseAccessToken_theOtherSupabaseCredentials(t *testing.T) {
	// The credentials Supabase issues beside a personal access token, none of
	// which this pattern reads. The project API keys open with sb_publishable_
	// and sb_secret_ and are located by patterns of their own; the anon and
	// service_role keys those replaced are JWTs, which the JWT pattern locates
	// as what they are. This pattern finding nothing in any of them is the whole
	// of what it has to do about them.
	//
	// The boundary is worth pinning because the prefixes agree on their first two
	// characters: sbp_ carries the p of a personal access token where a project
	// key carries the underscore opening the word that names its kind. A
	// widening here — a letter admitted in front of the underscore, the prefix
	// read without regard to case — would reach the keys rather than fail.
	tests := []struct {
		name string
		src  string
	}{
		{
			name: "a project secret key",
			src:  "sb_secret_0123456789abcdef012345_01234567",
		},
		{
			name: "a project secret key in an environment assignment",
			src:  "SUPABASE_SECRET_KEY=sb_secret_0123456789abcdef012345_01234567",
		},
		{
			name: "a project publishable key",
			src:  "sb_publishable_0123456789abcdef012345_01234567",
		},
		{
			name: "an anon key of the format the project keys replaced",
			src:  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.0123456789abcdef",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := SupabaseAccessToken().Find(tt.src); len(got) != 0 {
				t.Errorf("Find(%q) = %v, want no span", tt.src, got)
			}
		})
	}
}

func Test_SupabaseAccessToken_holdsATokenTheInputCutShort(t *testing.T) {
	// What this scan settles where the input ends inside a candidate: the
	// candidate's own start while what is written of it could still be a
	// token in either form, held there until what comes next either carries
	// the body on to a token or closes it, and the whole input once what is
	// written rules out both. builtin_scan.go and
	// .claude/rules/builtin-patterns.md say why a scan reads what is written
	// of a candidate the input cut short rather than holding it unread.
	tests := []struct {
		name       string
		src        string
		wantSpans  []Span
		wantRetain int
	}{
		{
			// A body cut three characters short of the count, every
			// character of it one a body is written in, so its start is held
			// rather than released.
			name:       "a body the input cuts short",
			src:        "the token is sbp_0123456789abcdef0123456789abcdef0123",
			wantSpans:  nil,
			wantRetain: 13,
		},
		{
			// The prefix stands whole and the marker is cut inside, so which
			// of the two forms this candidate would be is not settled either.
			name:       "the marker the input cuts short",
			src:        "the token is sbp_oau",
			wantSpans:  nil,
			wantRetain: 13,
		},
		{
			// Neither form has chosen yet: the prefix alone could open
			// either of them.
			name:       "the prefix alone",
			src:        "the token is sbp_",
			wantSpans:  nil,
			wantRetain: 13,
		},
		{
			name:       "a body behind the marker the input cuts short",
			src:        "sbp_oauth_0123abcd",
			wantSpans:  nil,
			wantRetain: 0,
		},
		{
			// What is written of each of these already rules out both forms
			// — a character no body is written with behind the prefix or
			// behind the marker, or a marker that turns into something else
			// with the letter that leaves the shorter reading no digit — so no
			// text carrying on from here makes it a token and nothing is held
			// back.
			name:       "a body the input cuts short, with an uppercase letter in it",
			src:        "sbp_0123ABCD",
			wantSpans:  nil,
			wantRetain: len("sbp_0123ABCD"),
		},
		{
			name:       "a body behind the marker the input cuts short, with a letter past f in it",
			src:        "sbp_oauth_0123g",
			wantSpans:  nil,
			wantRetain: len("sbp_oauth_0123g"),
		},
		{
			name:       "a marker turning into something else, cut short",
			src:        "sbp_oax",
			wantSpans:  nil,
			wantRetain: len("sbp_oax"),
		},
		{
			name:       "the prefix with a word behind it, the input cutting the line short",
			src:        "see sbp_ here",
			wantSpans:  nil,
			wantRetain: len("see sbp_ here"),
		},
		{
			// A whole token followed by ordinary text settles the whole
			// input: nothing behind it can turn the token into anything else
			// or open a further candidate.
			name:       "a whole token followed by prose",
			src:        "the token is sbp_0123456789abcdef0123456789abcdef01234567 done",
			wantSpans:  []Span{{13, 57}},
			wantRetain: 62,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotSpans, gotRetain := SupabaseAccessToken().Find(tt.src)
			if !slices.Equal(gotSpans, tt.wantSpans) {
				t.Errorf("Find(%q) spans = %v, want %v", tt.src, gotSpans, tt.wantSpans)
			}
			if gotRetain != tt.wantRetain {
				t.Errorf("Find(%q) retain = %d, want %d", tt.src, gotRetain, tt.wantRetain)
			}
		})
	}
}

// Test_SupabaseAccessToken_adjacentToTheOtherSupabaseCredentials drives what
// Test_SupabaseAccessToken_theOtherSupabaseCredentials does not: a project key
// standing with nothing between it and a token rather than elsewhere in the
// text. Neither prefix can be found inside the other's — a project key opens
// with sb_ and a letter naming its kind rather than sbp_, and a token carries
// no sb_secret_ or sb_publishable_ in its prefix, its marker or its
// hexadecimal body — so the join holds on both sides and this pattern locates
// the token alone, wherever in the pair it stands.
func Test_SupabaseAccessToken_adjacentToTheOtherSupabaseCredentials(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []Span
	}{
		{
			name: "a token immediately followed by a project secret key",
			src:  "sbp_0123456789abcdef0123456789abcdef01234567sb_secret_0123456789abcdef012345_01234567",
			want: []Span{{0, 44}},
		},
		{
			name: "a project secret key immediately followed by a token",
			src:  "sb_secret_0123456789abcdef012345_01234567sbp_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{41, 85}},
		},
		{
			name: "a token immediately followed by a project publishable key",
			src:  "sbp_0123456789abcdef0123456789abcdef01234567sb_publishable_0123456789abcdef012345_01234567",
			want: []Span{{0, 44}},
		},
		{
			name: "a project publishable key immediately followed by a token",
			src:  "sb_publishable_0123456789abcdef012345_01234567sbp_0123456789abcdef0123456789abcdef01234567",
			want: []Span{{46, 90}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := SupabaseAccessToken().Find(tt.src); !slices.Equal(got, tt.want) {
				t.Errorf("Find(%q) = %v, want %v", tt.src, got, tt.want)
			}
		})
	}
}

func Test_supabaseAccessTokenPrefix(t *testing.T) {
	// The two things the prefix is doing beyond naming the format. Its last
	// character belongs to no body, so a body begins where a prefix ends and
	// nowhere else; its first belongs to no body either, which is what
	// Test_SupabaseAccessToken_noTokenBeginsInsideAnother rests on. A
	// prefix built any other way would leave both of those claims standing for
	// nothing, which is not a failure anything else here reports.
	if supabaseAccessTokenPrefix == "" {
		t.Fatal("the pattern carries no prefix, so it locates nothing")
	}
	if c := supabaseAccessTokenPrefix[len(supabaseAccessTokenPrefix)-1]; isSupabaseAccessTokenSecretByte(c) {
		t.Errorf("the prefix closes with %q, which a body is written with", c)
	}
	if c := supabaseAccessTokenPrefix[0]; isSupabaseAccessTokenSecretByte(c) {
		t.Errorf("the prefix opens with %q, which a body is written with", c)
	}
}

// Test_supabaseAccessTokenAnchor holds the prefix to carrying the byte the scan
// searches the input for at the index it reads a candidate back from, and to
// the one thing the scan's resume rests on that is the prefix's own.
// builtin_scan.go says why the first is held here rather than left to the
// targets.
//
// The resume is the second. A candidate that carries the prefix resumes where
// its secret begins rather than a byte along, which steps over the positions
// inside the prefix and inside the marker behind it, and that is sound only
// while no token can begin at one of them. The prefix carries the character it
// opens with nowhere else, and Test_supabaseAccessTokenPrefix above holds the
// marker to carrying it nowhere at all.
func Test_supabaseAccessTokenAnchor(t *testing.T) {
	if supabaseAccessTokenAnchorIndex >= len(supabaseAccessTokenPrefix) {
		t.Fatalf("the anchor stands at %d, the prefix is %d characters",
			supabaseAccessTokenAnchorIndex, len(supabaseAccessTokenPrefix))
	}
	if c := supabaseAccessTokenPrefix[supabaseAccessTokenAnchorIndex]; c != supabaseAccessTokenAnchor {
		t.Errorf("the prefix carries %q where the scan searches for %q, so no candidate is ever found at it",
			c, byte(supabaseAccessTokenAnchor))
	}
	if i := strings.IndexByte(supabaseAccessTokenPrefix[1:], supabaseAccessTokenPrefix[0]); i >= 0 {
		t.Errorf("the prefix carries %q again at %d, so a token can begin inside one and the resume at the secret steps over it",
			supabaseAccessTokenPrefix[0], i+1)
	}
}

func Test_supabaseAccessTokenOAuthMarker(t *testing.T) {
	// The marker is read greedily: a candidate carrying it is read as the longer
	// form and never as the shorter one afterwards. That is only sound while the
	// two readings cannot both apply, and what makes them exclusive is the
	// marker's first character — where the shorter reading needs a character of
	// the body's alphabet, the marker puts one that is not.
	if supabaseAccessTokenOAuthMarker == "" {
		t.Fatal("the marker is empty, so the two forms are the same and the reading is not greedy at all")
	}
	if c := supabaseAccessTokenOAuthMarker[0]; isSupabaseAccessTokenSecretByte(c) {
		t.Errorf("the marker opens with %q, which a body is written with, so a candidate could be read both ways", c)
	}

	// And it closes with a character no body carries, so the body of an oauth
	// token begins where the marker ends as the body of a personal one begins
	// where the prefix does.
	if c := supabaseAccessTokenOAuthMarker[len(supabaseAccessTokenOAuthMarker)-1]; isSupabaseAccessTokenSecretByte(c) {
		t.Errorf("the marker closes with %q, which a body is written with", c)
	}
}

func Test_supabaseAccessTokenChars(t *testing.T) {
	// Forty is the count in the vendor's own expression, and the length of the
	// example the Management API introduction prints: four hexadecimal
	// characters, thirty-two masked and four more. Forty-four and fifty are what
	// it comes to behind the prefix and behind the prefix and the marker, which
	// is what the two constants the scan reads must still be.
	const documentedBody = 4 + 32 + 4
	if supabaseAccessTokenSecretChars != documentedBody {
		t.Errorf("a body is read as %d characters, the documented example is %d", supabaseAccessTokenSecretChars, documentedBody)
	}
	if want := 44; supabaseAccessTokenChars != want {
		t.Errorf("a token is read as %d characters, want %d", supabaseAccessTokenChars, want)
	}
	if want := 50; supabaseAccessTokenOAuthChars != want {
		t.Errorf("an oauth token is read as %d characters, want %d", supabaseAccessTokenOAuthChars, want)
	}
}

func Test_isSupabaseAccessTokenSecretByte(t *testing.T) {
	// The lowercase hexadecimal digits and nothing else, stated over every byte
	// rather than by example. Uppercase is not admitted, where the Grafana
	// checksum admits it, for the reason
	// builtin_supabase_access_token.go weighs.
	for c := range 256 {
		b := byte(c)
		want := '0' <= b && b <= '9' || 'a' <= b && b <= 'f'
		if got := isSupabaseAccessTokenSecretByte(b); got != want {
			t.Errorf("isSupabaseAccessTokenSecretByte(%q) = %v, want %v", b, got, want)
		}
	}
}

func Test_supabaseAccessTokenSecretEnd(t *testing.T) {
	// The count and the character class together, stated over every byte rather
	// than by example. A secret the end of the input cut short is read over the
	// same class, and is cut only while every byte written is one a body
	// carries.
	body := strings.Repeat("a", supabaseAccessTokenSecretChars)

	if end, ok, cut := supabaseAccessTokenSecretEnd(body, 0); !ok || cut || end != len(body) {
		t.Errorf("supabaseAccessTokenSecretEnd(%q) = %d, %v, %v, want a run of %d characters to be one", body, end, ok, cut, supabaseAccessTokenSecretChars)
	}
	if end, ok, _ := supabaseAccessTokenSecretEnd(body+"a", 0); !ok || end != len(body) {
		t.Errorf("supabaseAccessTokenSecretEnd(%q) = %d, %v, want the secret to end at the count", body+"a", end, ok)
	}
	if _, ok, cut := supabaseAccessTokenSecretEnd(body[:len(body)-1], 0); ok || !cut {
		t.Errorf("supabaseAccessTokenSecretEnd(%q) = %v, %v, want a run one short to be cut by the end of the input", body[:len(body)-1], ok, cut)
	}

	for i := range supabaseAccessTokenSecretChars {
		for c := range 256 {
			b := byte(c)
			want := isSupabaseAccessTokenSecretByte(b)

			src := body[:i] + string([]byte{b}) + body[i+1:]
			if _, ok, cut := supabaseAccessTokenSecretEnd(src, 0); ok != want || cut {
				t.Errorf("supabaseAccessTokenSecretEnd(%q) = %v, %v with %q at %d, want %v, false", src, ok, cut, b, i, want)
			}

			if i+1 == supabaseAccessTokenSecretChars {
				continue
			}
			short := body[:i] + string([]byte{b})
			if _, ok, cut := supabaseAccessTokenSecretEnd(short, 0); ok || cut != want {
				t.Errorf("supabaseAccessTokenSecretEnd(%q) = %v, %v with %q at %d, want false, %v", short, ok, cut, b, i, want)
			}
		}
	}
}

// referenceSupabaseAccessToken is the expression the scan in
// builtin_supabase_access_token.go reads by hand: the statement of what a
// Supabase access token is, kept here so that the scan can be held to it.
//
// The prefix, the marker, the count and the character class are spelled again
// rather than built from supabaseAccessTokenPrefix,
// supabaseAccessTokenOAuthMarker,
// supabaseAccessTokenSecretChars and
// isSupabaseAccessTokenSecretByte. A reference sharing those
// declarations could not disagree with the scan about them, and it is exactly
// that disagreement the fuzz target below is for: the two have to be changed
// together or reported apart.
//
// The counted repetition here is exact, so the machine an engine builds for a
// candidate is forty states wide and read once, and the literal in front of it
// is the one both forms open with, which is what an engine searches the text
// for. That is what lets this reference be an expression at all, where the
// Anthropic one is written out for a floor spelled as a counted repetition and
// the Notion one for an alternation of two literals sharing no character.
//
// The optional group is where the expression and the scan state the grammar
// differently, and they still cannot disagree about what they locate. An engine
// takes the group greedily and falls back to the empty branch where the forty
// characters behind it do not follow; the scan takes the marker wherever it
// stands and never tries the shorter reading. The two coincide because the
// marker opens with a character no body is written with, so the branch the scan
// does not try is one that cannot match — which is what
// Test_supabaseAccessTokenOAuthMarker holds and what this target would
// report were it to stop being true.
var referenceSupabaseAccessToken = regexp.MustCompile(`sbp_(?:oauth_)?[0-9a-f]{40}`)

// referenceSupabaseAccessTokenFind locates tokens the plain way: the
// leftmost match of the expression above, then the leftmost one beginning after
// that match's first byte, over and over, with nothing remembered between them.
//
// FindAllStringIndex resumes past a match, and here that would report the same
// spans: no token is written inside another, so nothing stands between the end
// of a match and the next candidate. It is written this way all the same,
// because asking at every byte is the shorter rule the scan's two resumptions
// are held to. This one takes neither of the steps the scan takes: the scan
// resumes a byte past the anchor where a candidate carried no prefix, and past
// the prefix and whatever marker stood behind it where one did, and
// builtin_supabase_access_token.go argues both. A reference resuming where the
// scan resumes would compare each of those skips with itself, and the target
// would go on passing however far either was widened. Asking at every byte
// costs this one nothing beyond a constant: every candidate reads at most fifty
// characters, here as in the scan, so neither has a run to walk and there is no
// cursor for either to be wrong about.
func referenceSupabaseAccessTokenFind(src string) []Span {
	var spans []Span
	for i := 0; i < len(src); {
		loc := referenceSupabaseAccessToken.FindStringIndex(src[i:])
		if loc == nil {
			break
		}
		start := i + loc[0]
		spans = append(spans, Span{Start: start, End: i + loc[1]})
		i = start + 1
	}
	return spans
}

// FuzzSupabaseAccessToken_matchesReference guards the hand-written scan:
// the prefix it searches for, the marker it reads behind that prefix, the count
// it reads behind either of them, the character class it reads them in and the
// byte it resumes at may none of them change which tokens are located.
func FuzzSupabaseAccessToken_matchesReference(f *testing.F) {
	f.Add("nothing to see here")
	f.Add("SUPABASE_ACCESS_TOKEN=sbp_0123456789abcdef0123456789abcdef01234567")
	f.Add("sbp_oauth_0123456789abcdef0123456789abcdef01234567")       // the oauth form
	f.Add("sbp_0123456789abcdef0123456789abcdef0123456")              // a body one short
	f.Add("sbp_0123456789abcdef0123456789abcdef012345678")            // and a run longer than one
	f.Add("sbp_oauth_0123456789abcdef0123456789abcdef0123456")        // an oauth body one short
	f.Add("sbp_0123456789ABCDEF0123456789ABCDEF01234567")             // an uppercase body
	f.Add("sbp_0123456789abcdefg123456789abcdef01234567")             // a letter past f
	f.Add("sbp_0123456789abcdef_123456789abcdef01234567")             // an underscore inside the body
	f.Add("sbp_0123456789abcdef-123456789abcdef01234567")             // and a hyphen
	f.Add("sbp-0123456789abcdef0123456789abcdef01234567")             // a hyphen where the prefix carries its underscore
	f.Add("SBP_0123456789abcdef0123456789abcdef01234567")             // an uppercase prefix
	f.Add("sbp_oauth0123456789abcdef0123456789abcdef01234567")        // the marker without its underscore
	f.Add("sbp_OAUTH_0123456789abcdef0123456789abcdef01234567")       // an uppercase marker
	f.Add("sbp_oauth_oauth_0123456789abcdef0123456789abcdef01234567") // the marker twice
	f.Add("sbp_0123456789abcdef\n123456789abcdef01234567")
	f.Add("xsbp_0123456789abcdef0123456789abcdef01234567")
	// A digest behind the prefix, which is a token's format exactly, and one
	// long enough that the count is all that ends the match.
	f.Add("sbp_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	f.Add("sbp_0123456789abcdef0123456789abcdef")
	// A prefix in front of a token, which a scan stepping over what it declined
	// would never reach, and two tokens with nothing between them.
	f.Add("sbp_sbp_0123456789abcdef0123456789abcdef01234567")
	f.Add("sbp_oauth_sbp_oauth_0123456789abcdef0123456789abcdef01234567")
	f.Add("sbp_sbp_oauth_0123456789abcdef0123456789abcdef01234567")
	f.Add("sbp_g0123456789abcdef0123456789abcdef0123456")
	f.Add("sbp_oauth_G123456789abcdef0123456789abcdef01234567")
	f.Add("sbp_oauth_0123456789abcdef0123456789abcdef012345678")
	f.Add("sbp_0123456789abcdef0123456789abcdef01234567sbp_0123456789abcdef0123456789abcdef01234567")
	f.Add("sbp_0123456789abcdef0123456789abcdef01234567sbp_oauth_0123456789abcdef0123456789abcdef01234567")
	// Candidate positions crowded as close as they can be, with and without the
	// marker, and a run of the character both close on.
	f.Add(strings.Repeat("sbp_", 32))
	f.Add(strings.Repeat("sbp_oauth_", 32))
	f.Add(strings.Repeat("sbp_", 32) + "0123456789abcdef0123456789abcdef01234567")
	f.Add(strings.Repeat("sbp_0123456789abcdef0123456789abcdef01234567", 8))
	f.Add(strings.Repeat("_", 128))
	// The Supabase project API keys, which this pattern locates nothing in.
	f.Add("sb_secret_0123456789abcdef012345_01234567")
	f.Add("sb_publishable_0123456789abcdef012345_01234567")

	fuzzAgainstReference(f, SupabaseAccessToken().Find, referenceSupabaseAccessTokenFind)
}

// supabaseAccessTokenFindBenchmarks is what this scan is timed on. The
// builtinPatterns entry for the pattern names it, and BenchmarkBuiltins times
// every case it holds under the pattern's own name, so that a built-in cannot
// arrive without a benchmark. Every case is held to the count it states under a
// plain go test as well, which is what a benchmark nobody has run yet cannot be.
func supabaseAccessTokenFindBenchmarks() []benchmarkCase {
	// Nothing in an ordinary line opens the prefix, so what the line times is
	// the search for it — which is most of what this pattern costs a caller
	// whose text holds no token.
	line := `time=2026-08-17T00:00:00Z level=info msg="calling api" url=https://api.supabase.com/v1/projects `
	token := "sbp_0123456789abcdef0123456789abcdef01234567"
	oauth := "sbp_oauth_0123456789abcdef0123456789abcdef01234567"

	return []benchmarkCase{
		{
			name:  "no value",
			src:   line,
			spans: 0,
		},
		{
			// The prefix is four characters, so a run of them holds a candidate
			// for every four it has. Each is turned away by the first byte the
			// body is read at, which is the cheapest this scan declines a
			// candidate for.
			name:  "candidates that are not values",
			src:   strings.Repeat("sbp_", 512),
			spans: 0,
		},
		{
			// The same crowding with the marker to read first, which is what a
			// candidate pays before its body is looked at.
			name:  "candidates carrying the marker",
			src:   strings.Repeat("sbp_oauth_", 512),
			spans: 0,
		},
		{
			// The other way a candidate fails: a run of the right alphabet up to
			// its last character, so the whole of the body is walked before the
			// candidate is turned away.
			name:  "candidates walked to their last character",
			src:   strings.Repeat("sbp_0123456789abcdef0123456789abcdef0123456g ", 16),
			spans: 0,
		},
		{
			name:  "one value",
			src:   line + "token=" + token,
			spans: 1,
		},
		{
			name:  "one value carrying the marker",
			src:   line + "token=" + oauth,
			spans: 1,
		},
		{
			name:  "one value in a long line",
			src:   strings.Repeat(line, 32) + "token=" + token,
			spans: 1,
		},
		{
			name:  "many values",
			src:   strings.Repeat(line+"token="+token+"\n", 32),
			spans: 32,
		},
	}
}
