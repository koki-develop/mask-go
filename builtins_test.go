package mask

import (
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// builtinPatterns is what every built-in pattern is held to, one entry a
// pattern. A pattern added to builtins in builtins.go is added here as well,
// and the tests below then hold it to the properties every built-in shares, so
// that it arrives with them already in force rather than with each one written
// out by hand.
//
// The samples say only "this is one of these", which is all the properties
// need. What exactly is located, and what is left alone, is written out case by
// case in the builtin_<name>_test.go beside the pattern instead; the tables
// there stay the statement of behaviour and each of their cases still carries
// its own input.
//
// The anchors say the opposite of a sample: what opens a candidate of this kind
// with a body too short to be a value, so that a scan reaches for one and drops
// it. TestMasker_Mask_withoutMatchDoesNotAllocate (mask_test.go) is what reads
// them, and it needs one from every built-in — a scan whose anchor is missing
// there is never reached, and the allocation it might do per candidate goes
// measured by prose that opens no candidate at all. Naming them here is what
// makes that reach the whole registry: written out as one string in that test,
// the anchors of a pattern added later are simply absent, and nothing reports
// the hole.
//
// What is held of an anchor is that it is not a value, which
// Test_builtins_anchorsAreNotValues drives. That it opens a candidate at all is
// not held and cannot be: opening one is a step inside a scan, and a scan
// reports spans rather than the positions it looked at, so an anchor spelled
// wrongly and one that turns a scan away on its first byte report the same
// nothing. It is a choice made where the scan was written, by whoever knew what
// the cheapest rejection there costs, and it is written here rather than in the
// test so that changing the scan and changing the anchor are the same edit.
//
// The benchmarks are named rather than written out for the same reason and one
// more: what is worth timing in a scan is crafted against what that one scan
// remembers, so it belongs beside it, while what times it is BenchmarkBuiltins
// reading this table. That is what holds a pattern to being timed at all — a
// benchmark written as a function a pattern could be left unwritten for a
// pattern and nothing would say so — and it puts every case under
// Test_builtins_benchmarkCasesHoldTheirValues, which holds it to the count it
// states without -bench being run.
var builtinPatterns = []struct {
	name       string                 // what Name() must report
	pattern    func() Pattern         // the exported accessor
	ref        func(string) []Span    // the plain implementation the scan must agree with
	samples    []string               // inputs holding a value of this kind
	anchors    []string               // what opens a candidate, too short to be a value
	benchmarks func() []benchmarkCase // what the scan is timed on
}{
	{
		name:    "age-secret-key",
		pattern: AgeSecretKey,
		ref:     referenceAgeSecretKeyFind,
		samples: []string{
			"AGE_SECRET_KEY=AGE-SECRET-KEY-1023456789ACDEF023456789ACDEF023456789ACDEF023456789ACDEF02",
			"AGE-SECRET-KEY-PQ-1023456789ACDEF023456789ACDEF023456789ACDEF023456789ACDEF02",
			"AGE-SECRET-KEY-1023456789ACDEF023456789ACDEF023456789ACDEF023456789ACDEF02AGE-SECRET-KEY-PQ-1023456789ACDEF023456789ACDEF023456789ACDEF023456789ACDEF02",
			"AGE-SECRET-KEY-1023456789ACDEF023456789ACDEF023456789ACDEF023456789ACDEF0234",
		},
		anchors: []string{
			"AGE-SECRET-KEY-1023456789ACDEF",
			"AGE-SECRET-KEY-PQ-1023456789ACDEF",
		},
		benchmarks: ageSecretKeyFindBenchmarks,
	},
	{
		name:    "airtable-personal-access-token",
		pattern: AirtablePersonalAccessToken,
		ref:     referenceAirtablePersonalAccessTokenFind,
		samples: []string{
			"AIRTABLE_API_KEY=pat0123456789abcd.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"patABCDEFghij0123.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"patpat0123456789abcd.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"patpat0123456789a.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"pat0123456789abcd.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefpat0123456789abcd.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"pat0123456789abcd.0123456789abcdef"},
		benchmarks: airtablePersonalAccessTokenFindBenchmarks,
	},
	{
		name:    "anthropic-credential",
		pattern: AnthropicCredential,
		ref:     referenceAnthropicCredentialFind,
		samples: []string{
			"ANTHROPIC_API_KEY=sk-ant-api03-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
			"sk-ant-admin01-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
			"sk-ant-oat01-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
			"sk-ant-api03-0123456789abcdef-123456789abcdef_123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
			"sk-ant-a-sk-ant-api03-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
		},
		anchors:    []string{"sk-ant-"},
		benchmarks: anthropicCredentialFindBenchmarks,
	},
	{
		name:    "astra-db-application-token",
		pattern: AstraDBApplicationToken,
		ref:     referenceAstraDBApplicationTokenFind,
		samples: []string{
			"ASTRA_DB_APPLICATION_TOKEN=AstraCS:0123456789abcdefghijklmn:0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr",
			"AstraCS:0123456789ab-defghijklmn:0123456789abcdefghijklmnopqrstuv_xyz0123456789abcdefghijklmnopqr",
			"AstraCS:AstraCS:0123456789abcdefghijklmn:0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr",
			"AstraCS:0123456789abcdefgAstraCS:0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr",
			"AstraCS:0123456789abcdefghijklmn:0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrAstraCS:0123456789abcdefghijklmn:0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr",
		},
		anchors:    []string{"AstraCS:0123456789"},
		benchmarks: astraDBApplicationTokenFindBenchmarks,
	},
	{
		name:    "atlas-service-account-secret",
		pattern: AtlasServiceAccountSecret,
		ref:     referenceAtlasServiceAccountSecretFind,
		samples: []string{
			"MONGODB_ATLAS_CLIENT_SECRET=mdb_sa_sk_0123456789abcdefghijklmnopqrstuvwxyz0123",
			"mdb_sa_sk_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123",
			"mdb_sa_sk_-123456789abcdefghijklmnopqrstuvwxyz012_",
			"mdb_sa_sk_mdb_sa_sk_0123456789abcdefghijklmnopqrstuvwxyz0123",
			"mdb_sa_sk_0123456789abcdefghijklmnopqrstuvwxyz0123mdb_sa_sk_0123456789abcdefghijklmnopqrstuvwxyz0123",
			"mdb_sa_sk_0123456789abcdefghijklmnopqrstuvwxyz0123 mdb_sa_sk_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123",
		},
		anchors:    []string{"mdb_sa_sk_0123456789abcdef"},
		benchmarks: atlasServiceAccountSecretFindBenchmarks,
	},
	{
		name:    "aws-access-key-id",
		pattern: AWSAccessKeyID,
		ref:     referenceAWSAccessKeyIDFind,
		samples: []string{
			"AWS_ACCESS_KEY_ID=AKIA0123456789ABCDEF",
			"ASIA0123456789ABCDEF",
			"ASIAKIA0123456789ABCDEF",
			"AKIA0123456789ABCDEFASIA0123456789ABCDEF",
		},
		anchors:    []string{"AKIA0123456789ABCDE", "ASIA0123456789ABCDE"},
		benchmarks: awsAccessKeyIDFindBenchmarks,
	},
	{
		name:    "aws-secret-access-key",
		pattern: AWSSecretAccessKey,
		ref:     referenceAWSSecretAccessKeyFind,
		samples: []string{
			"AWS_SECRET_ACCESS_KEY=0123456789abcdef0123456789abcdef01234567",
			"aws_secret_access_key = 0123456789abcdef0123456789abcdef01234567",
			`{"SecretAccessKey": "0123456789abcdef0123456789ab+/ef01234567"}`,
			"secretAccessKey=0123456789abcdefABCDEF0123456789abcdef01",
			"aws configure set aws_secret_access_key 0123456789abcdef0123456789abcdef01234567",
			"secret-access-key: 0123456789abcdef0123456789abcdef01234567",
			"aws_secret_access_key\t=\t0123456789abcdef0123456789abcdef01234567",
			"aws_secret_access_key='0123456789abcdef0123456789abcdef01234567'",
			"aws_secret_access_key=0123456789abcdefghijklmnopqrstuvwxyzABCD",
			"aws_secret_access_key=0123456789abcdefGHIJKLMNOPQRSTUVWXYZ+/01",
			"aws_secret_access_key" + "                " + "=" + "                " + "0123456789abcdef0123456789abcdef01234567",
		},
		anchors:    []string{"secret_access_key=0123456789abcdef0123", `SecretAccessKey": "0123456789abcdef`},
		benchmarks: awsSecretAccessKeyFindBenchmarks,
	},
	{
		name:    "axiom-api-token",
		pattern: AxiomAPIToken,
		ref:     referenceAxiomAPITokenFind,
		samples: []string{
			"AXIOM_TOKEN=xaat-01234567-89ab-cdef-0123-456789abcdef",
			"xaat-xaat-01234567-89ab-cdef-0123-456789abcdef",
			"xaat-01234567-89ab-cdef-0123-456789abcdefxaat-01234567-89AB-CDEF-0123-456789ABCDEF",
		},
		anchors:    []string{"xaat-01234567-89ab-cdef"},
		benchmarks: axiomAPITokenFindBenchmarks,
	},
	{
		name:    "axiom-personal-access-token",
		pattern: AxiomPersonalAccessToken,
		ref:     referenceAxiomPersonalAccessTokenFind,
		samples: []string{
			"AXIOM_TOKEN=xapt-01234567-89ab-cdef-0123-456789abcdef",
			"xapt-01234567-89AB-CDEF-0123-456789ABCDEF",
			"xapt-xapt-01234567-89ab-cdef-0123-456789abcdef",
			"xapt-01234567-89ab-cdef-0123-456789abcdefxapt-01234567-89AB-CDEF-0123-456789ABCDEF",
		},
		anchors:    []string{"xapt-01234567-89ab-cdef"},
		benchmarks: axiomPersonalAccessTokenFindBenchmarks,
	},
	{
		name:    "buildkite-token",
		pattern: BuildkiteToken,
		ref:     referenceBuildkiteTokenFind,
		samples: []string{
			"BUILDKITE_API_TOKEN=bkua_0123456789abcdef0123456789abcdef01234567",
			"bkct_0123456789abcdef0123456789abcdef01234567",
			"bkpat_0123456789ABCDEF0123456789ABCDEF01234567",
			"bkaa_0123456789abcdef-0123456789abcdef_01234567",
			"bkua_bkct_0123456789abcdef0123456789abcdef01234567",
			"bkua_0123456789abcdef0123456789abcdef01234567 bkjat_0123456789abcdef0123456789abcdef01234567",
		},
		anchors: []string{
			"bkua_0123456789abcdef0123456789abcdef0123456",
			"bkpat_0123456789abcdef0123456789abcdef0123456",
		},
		benchmarks: buildkiteTokenFindBenchmarks,
	},
	{
		name:    "circleci-api-token",
		pattern: CircleCIAPIToken,
		ref:     referenceCircleCIAPITokenFind,
		samples: []string{
			"CIRCLE_TOKEN=CCIPAT_0123456789abcdef012345_0123456789abcdef0123456789abcdef01234567",
			"CCIPRJ_0123456789abcdef012345_0123456789abcdef0123456789abcdef01234567",
			"CCIPAT_0123456789abcdef012345_0123456789ABCDEF0123456789ABCDEF01234567",
			"CCIPAT_0123456789abcdefCCIPAT_0123456789abcdef012345_0123456789abcdef0123456789abcdef01234567",
			"CCIPAT_0123456789abcdef012345_0123456789abcdef0123456789abcdef012345CCIPAT_0123456789abcdef012345_0123456789abcdef0123456789abcdef01234567",
			"CCIPAT_0123456789abcdef012345_0123456789abcdef0123456789abcdef01234567CCIPRJ_0123456789abcdef012345_0123456789abcdef0123456789abcdef01234567",
		},
		anchors:    []string{"CCIPAT_0123456789abcdef012345_0123", "CCIPRJ_0123456789abcdef012345_0123"},
		benchmarks: circleCIAPITokenFindBenchmarks,
	},
	{
		name:    "clojars-deploy-token",
		pattern: ClojarsDeployToken,
		ref:     referenceClojarsDeployTokenFind,
		samples: []string{
			"CLOJARS_PASSWORD=CLOJARS_0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab",
			"CLOJARS_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abCLOJARS_0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab",
			"CLOJARS_CLOJARS_0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab",
			"CLOJARS_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"CLOJARS_0123456789abcdef"},
		benchmarks: clojarsDeployTokenFindBenchmarks,
	},
	{
		name:    "cloudflare-api-key",
		pattern: CloudflareAPIKey,
		ref:     referenceCloudflareAPIKeyFind,
		samples: []string{
			"CLOUDFLARE_API_KEY=cfk_0123456789abcdef0123456789abcdef0123456789abcdef",
			"cfk_0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			"cfk_0123456789abcdefghijklmnopqrstuvwxyzABCD0123abcd",
			"cfk_cfk_0123456789abcdef0123456789abcdef0123456789abcdef",
			"cfk_0123456789abcdef0123456789abcdef01234567012345cfk_0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"cfk_0123"},
		benchmarks: cloudflareAPIKeyFindBenchmarks,
	},
	{
		name:    "cloudflare-api-token",
		pattern: CloudflareAPIToken,
		ref:     referenceCloudflareAPITokenFind,
		samples: []string{
			"CLOUDFLARE_API_TOKEN=cfut_0123456789abcdef0123456789abcdef0123456789abcdef",
			"cfat_0123456789abcdef0123456789abcdef0123456789abcdef",
			"cfut_0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			"cfut_0123456789abcdefghijklmnopqrstuvwxyzABCD0123abcd",
			"cfut_cfut_0123456789abcdef0123456789abcdef0123456789abcdef",
			"cfut_0123456789abcdef0123456789abcdef012345670123abcfut_0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"cfut_0123", "cfat_0123"},
		benchmarks: cloudflareAPITokenFindBenchmarks,
	},
	{
		name:    "cloudflare-origin-ca-key",
		pattern: CloudflareOriginCAKey,
		ref:     referenceCloudflareOriginCAKeyFind,
		// One sample, and the length of a key is why: a hundred and seventy-six
		// characters, where what the sweeps drive over a sample grows faster
		// than the sample does — builtinInputs writes out every prefix of one,
		// streamInputs doubles it, and splits cuts each derived input at every
		// offset. The race run has a budget (CLAUDE.md) and this package sits
		// near it, so what is written here is a key and nothing else. A key
		// against a word character, a key in prose, a key cut short and two
		// keys in one text are what those helpers build from this one; a
		// candidate that is no key is what the anchors entry below carries; and
		// a key standing inside such a candidate is written out in
		// Test_CloudflareOriginCAKey_noKeyBeginsInsideAnother and in the
		// corpus, neither of which pays for it here.
		samples: []string{
			"v1.0-0123456789abcdef01234567-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef01",
		},
		anchors:    []string{"v1.0-0123456789abcdef01234567-0123456789abcdef"},
		benchmarks: cloudflareOriginCAKeyFindBenchmarks,
	},
	{
		name:    "crates-io-token",
		pattern: CratesIOToken,
		ref:     referenceCratesIOTokenFind,
		samples: []string{
			"CARGO_REGISTRY_TOKEN=cio0123456789abcdef0123456789abcdef",
			"cio_tp_0123456789abcdef0123456789abcdef",
			"cio0123456789ABCDEF0123456789ABCDEF",
			"cio_tp_0123456789ABCDEF0123456789ABCDEF",
			"ciocio0123456789abcdef0123456789abcdef",
			"cio_tp_0123456789abcdef0123456cio0123456789abcdef0123456789abcdef",
			"cio0123456789abcdef0123456789abcdefcio0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"cio0123456789", "cio_tp_0123456789"},
		benchmarks: cratesIOTokenFindBenchmarks,
	},
	{
		name:    "databricks-oauth-client-secret",
		pattern: DatabricksOAuthClientSecret,
		ref:     referenceDatabricksOAuthClientSecretFind,
		samples: []string{
			"DATABRICKS_CLIENT_SECRET=dose0123456789abcdef0123456789abcdef",
			"dose0123456789abcdef0123456789abcdef",
			"dosedose0123456789abcdef0123456789abcdef",
			"dose0123456789abcdef0123456789abcdedose0123456789abcdef0123456789abcdef",
			"dose0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"dose0123456789abcdef"},
		benchmarks: databricksOAuthClientSecretFindBenchmarks,
	},
	{
		name:    "databricks-personal-access-token",
		pattern: DatabricksPersonalAccessToken,
		ref:     referenceDatabricksPersonalAccessTokenFind,
		samples: []string{
			"DATABRICKS_TOKEN=dapi0123456789abcdef0123456789abcdef",
			"dapi0123456789abcdef0123456789abcdef-2",
			"dapidapi0123456789abcdef0123456789abcdef",
			"dapi0123456789abcdef0123456789abcddapi0123456789abcdef0123456789abcdef",
			"dapi0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"dapi0123456789abcdef"},
		benchmarks: databricksPersonalAccessTokenFindBenchmarks,
	},
	{
		name:    "digitalocean-token",
		pattern: DigitalOceanToken,
		ref:     referenceDigitalOceanTokenFind,
		samples: []string{
			"DIGITALOCEAN_TOKEN=dop_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"doo_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"dor_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"dop_v1_dop_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"dop_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdedop_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"dop_v1_0123456789"},
		benchmarks: digitalOceanTokenFindBenchmarks,
	},
	{
		name:    "docker-access-token",
		pattern: DockerAccessToken,
		ref:     referenceDockerAccessTokenFind,
		samples: []string{
			"DOCKER_TOKEN=dckr_pat_0123456789abcdef0123456789a",
			"DOCKER_TOKEN=dckr_oat_0123456789abcdef0123456789a",
			"dckr_pat_0123456789abcdef-123456789_",
			"dckr_oat_0123456789abcdef0123456789abcdef",
			"dckr_pat_dckr_pat_0123456789abcdef0123456789a",
			"dckr_oat_dckr_oat_0123456789abcdef0123456789a",
			"dckr_pat_0123456789abcdef0123456789adckr_pat_0123456789abcdef0123456789a",
		},
		anchors:    []string{"dckr_pat_0123456789abcdef", "dckr_oat_0123456789abcdef"},
		benchmarks: dockerAccessTokenFindBenchmarks,
	},
	{
		name:    "doppler-auth-token",
		pattern: DopplerAuthToken,
		ref:     referenceDopplerAuthTokenFind,
		samples: []string{
			"DOPPLER_TOKEN=dp.pt.0123456789abcdef0123456789abcdef0123456789a",
			"dp.st.dev.0123456789abcdef0123456789abcdef0123456789a",
			"dp.said.0123456789abcdef0123456789abcdef0123456789a",
			"dp.ct.0123456789abcdef0123456789abcdef0123456789abc",
			"dp.st.dp.st.dev.0123456789abcdef0123456789abcdef0123456789a",
			"dp.pt.0123456789abcdef0123456789abcdef0123456789adp.audit.0123456789abcdef0123456789abcdef0123456789a",
		},
		anchors:    []string{"dp.pt.0123456789abcdef", "dp.st.dev.0123456789abcdef"},
		benchmarks: dopplerAuthTokenFindBenchmarks,
	},
	{
		name:    "dub-api-key",
		pattern: DubAPIKey,
		ref:     referenceDubAPIKeyFind,
		samples: []string{
			"DUB_API_KEY=dub_0123456789abcdefghijklmn",
			"dub_0123456789ABCDEFGHIJKLMN",
			"dub_0123456789abcdefghijkdub_0123456789abcdefghijklmn",
			"dub_dub_0123456789abcdefghijklmn",
			"dub_0123456789abcdefghijklmndub_0123456789ABCDEFGHIJKLMN",
		},
		anchors:    []string{"dub_0123456789abcdef"},
		benchmarks: dubAPIKeyFindBenchmarks,
	},
	{
		name:    "duffel-access-token",
		pattern: DuffelAccessToken,
		ref:     referenceDuffelAccessTokenFind,
		samples: []string{
			"DUFFEL_ACCESS_TOKEN=duffel_live_0123456789abcdefghijklmnopqrstuvwxyz0123456",
			"duffel_test_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456",
			"duffel_test_duffel_test_0123456789abcdefghijklmnopqrstuvwxyz0123456",
			"duffel_live_0123456789abcdefghijklmnopqrstuvwxyz0123456duffel_test_0123456789abcdefghijklmnopqrstuvwxyz0123456",
			"duffel_live_0123456789abcdefghijklmnopqrstuvwxyz0123456 duffel_test_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456",
		},
		anchors:    []string{"duffel_live_0123456789abcdef", "duffel_test_0123456789abcdef"},
		benchmarks: duffelAccessTokenFindBenchmarks,
	},
	{
		name:    "dynatrace-token",
		pattern: DynatraceToken,
		ref:     referenceDynatraceTokenFind,
		samples: []string{
			"DT_API_TOKEN=dt0c01.0123456789ABCDEF01234567.0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			"dt0s16.0123456789ABCDEF01234567.0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			"dt0c01.dt0c01.0123456789ABCDEF01234567.0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			"dt0c01.0123456789ABCDEF01234567.0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEFdt0s16.0123456789ABCDEF01234567.0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
		},
		anchors:    []string{"dt0c01.0123456789ABCDEF01234567."},
		benchmarks: dynatraceTokenFindBenchmarks,
	},
	{
		name:    "fly-io-access-token",
		pattern: FlyIOAccessToken,
		ref:     referenceFlyIOAccessTokenFind,
		samples: []string{
			"FLY_API_TOKEN=fm2_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"Authorization: FlyV1 fm2_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"fm1r_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"fm1a_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"fm2_0123456789abcde+0123456789abcde/0123456789abcdef0123456789abcdef",
			"fm2_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd==",
			"fm2_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,fm2_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"fm2_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeffm2_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"fm2_0123456789abcdef", "fm1r_0123456789abcdef", "fm1a_0123456789abcdef"},
		benchmarks: flyIOAccessTokenFindBenchmarks,
	},
	{
		name:    "github-token",
		pattern: GitHubToken,
		ref:     referenceGitHubTokenFind,
		samples: []string{
			"GITHUB_TOKEN=ghp_0123456789abcdefghijklmnopqrstuvwxyz",
			"gho_0123456789abcdefghijklmnopqrstuvwxyz",
			"github_pat_0123456789abcdefABCDEF_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVW",
			"ghs_123456_eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhYmMifQ.0123456789abcdef",
			"ghu_123456_eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhYmMifQ.0123456789abcdef",
			"ghs_0123456789abcdefghijklmnopqrstuvwxyz0123_eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhYmMifQ.0123456789abcdef",
		},
		anchors:    []string{"ghp_0123456789", "github_pat_0"},
		benchmarks: githubTokenFindBenchmarks,
	},
	{
		name:    "gitlab-token",
		pattern: GitLabToken,
		ref:     referenceGitLabTokenFind,
		samples: []string{
			"GITLAB_TOKEN=glpat-0123456789abcdefghij",
			"gldt-0123456789abcdefghij",
			"glimt-0123456789abcdefghijklmno",
			"gloas-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01",
			"glcbt-0f_0123456789abcdefghij",
			"glptt-0123456789abcdefghij",
			"glptt-0123456789abcdefghijklmnopqrst",
			"glpat-0123456789abcdefghijklmnopq.012345678",
			"glpat-0123456789abcdefghijklmnopq.01.012345678",
			"glrt-t1_0123456789abcdefghijklmnopq.012345678",
			"glpat-0123456789abcdefglpat-0123456789abcdefghij",
		},
		anchors:    []string{"glpat-0"},
		benchmarks: gitLabTokenFindBenchmarks,
	},
	{
		name:    "google-api-key",
		pattern: GoogleAPIKey,
		ref:     referenceGoogleAPIKeyFind,
		samples: []string{
			"GOOGLE_API_KEY=AIza0123456789abcdefghijklmnopqrstuvwxy",
			"AIza0123456789abcdef-hijklmnopqrstuvwx_",
			"AIzaAIza0123456789abcdefghijklmnopqrstuvwxy",
			"AIza0123456789abcdefghijklmnopqrstuvwxyAIza0123456789abcdefghijklmnopqrstuvwxy",
		},
		anchors:    []string{"AIza0"},
		benchmarks: googleAPIKeyFindBenchmarks,
	},
	{
		name:    "grafana-service-account-token",
		pattern: GrafanaServiceAccountToken,
		ref:     referenceGrafanaServiceAccountTokenFind,
		samples: []string{
			"GRAFANA_TOKEN=glsa_0123456789abcdef0123456789abcdef_01234567",
			"glsa_0123456789ABCDEF0123456789ABCDEF_0123ABCD",
			"glsa_0123456789abcdef0123456789abcdef_01234567glsa_0123456789abcdef0123456789abcdef_01234567",
			"glsa_0123456789abcdef0123456789abglsa_012345670123456789abcdef01234567_89abcdef",
		},
		anchors:    []string{"glsa_0123"},
		benchmarks: grafanaServiceAccountTokenFindBenchmarks,
	},
	{
		name:    "groq-api-key",
		pattern: GroqAPIKey,
		ref:     referenceGroqAPIKeyFind,
		samples: []string{
			"GROQ_API_KEY=gsk_0123456789abcdefghijklmnopqrstuvwxyz0123456789abcd",
			"gsk_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCD",
			"gsk_0123456789abcdefghijklmnopqrstuvwxyz0123456789abcde",
			"gsk_0123456789abcdefghijklmnopqrstuvwxyz0123456789agsk_0123456789abcdefghijklmnopqrstuvwxyz0123456789abcd",
		},
		anchors:    []string{"gsk_0"},
		benchmarks: groqAPIKeyFindBenchmarks,
	},
	{
		name:    "harness-api-key",
		pattern: HarnessAPIKey,
		ref:     referenceHarnessAPIKeyFind,
		samples: []string{
			"HARNESS_API_KEY=pat.0123456789abcdefghijkl.0123456789abcdefghijklmn.0123456789abcdefghij",
			"sat.0123456789abcdefghijkl.0123456789abcdefghijklmn.0123456789abcdefghij",
			"pat.0123456789ab-defghijk_.0123456789abcdefghijklmn.0123456789abcdefghij",
			"pat.0123456789abcdefghijkl.0123456789abcdefghijklmn.0123456789abcdefghijklmn",
			"pat.0123456789abcdefghijkl.0123456789abcdefghijklmn.0123456789abcdefghijsat.0123456789abcdefghijkl.0123456789abcdefghijklmn.0123456789abcdefghij",
		},
		anchors: []string{
			"pat.0123456789abcdefghijkl.0123456789abcdefghijklmn.",
			"sat.0123456789abcdefghijkl.0123456789abcdefghijklmn.",
		},
		benchmarks: harnessAPIKeyFindBenchmarks,
	},
	{
		name:    "hashicorp-vault-token",
		pattern: HashiCorpVaultToken,
		ref:     referenceHashiCorpVaultTokenFind,
		samples: []string{
			"VAULT_TOKEN=hvs.0123456789abcdef01234567",
			"hvb.0123456789abcdef0123456789abcdef0123456789abcdef",
			"hvr.0123456789abcdef01234567",
			"hvs.0123456789abcdef-123456789_bcdef0123456789abcdef",
			"hvs.0123456789abcdef01234hvs.0123456789abcdef01234567",
		},
		anchors:    []string{"hvs.0123", "hvb.0123", "hvr.0123"},
		benchmarks: hashiCorpVaultTokenFindBenchmarks,
	},
	{
		name:    "hcp-terraform-api-token",
		pattern: HCPTerraformAPIToken,
		ref:     referenceHCPTerraformAPITokenFind,
		samples: []string{
			"TF_TOKEN_app_terraform_io=0123456789abcd.atlasv1.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef012",
			"0123456789abcd.atlasv1.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef012",
			"0123456789ABCD.atlasv1.0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF012",
			"0123456789abcd.atlasv1.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0120123456789abcd.atlasv1.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef012",
		},
		anchors: []string{
			"0123456789abcd.atlasv1.",
			"0123456789abcd.atlasv1.0123456789abcdef0123456789abcdef",
		},
		benchmarks: hcpTerraformAPITokenFindBenchmarks,
	},
	{
		name:    "heroku-api-token",
		pattern: HerokuAPIToken,
		ref:     referenceHerokuAPITokenFind,
		samples: []string{
			"HEROKU_API_KEY=HRKU-0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab",
			"HRKU-01234567-89ab-cdef-0123-456789abcdef",
			"HRKU-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
			"HRKU-HRKU-0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab",
			"HRKU-01234567-89ab-cdef-0123-456789abcdef0123456789abcdef01234567",
		},
		anchors:    []string{"HRKU-0123456789"},
		benchmarks: herokuAPITokenFindBenchmarks,
	},
	{
		name:    "honeycomb-api-key",
		pattern: HoneycombAPIKey,
		ref:     referenceHoneycombAPIKeyFind,
		samples: []string{
			"HONEYCOMB_API_KEY=hcxik_0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijkl",
			"hcaic_0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijkl",
			"hcxmk_0123456789abcdefghijklmnop:0123456789abcdefghijklmnopqrstuv",
			"hcxik_0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghcaik_0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijkl",
			"hcxik_0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklhcxmk_0123456789abcdefghijklmnop:0123456789abcdefghijklmnopqrstuv",
		},
		anchors: []string{
			"hcxik_0123456789abcdef",
			"hcxmk_0123456789abcdefghijklmnop:0123456789",
		},
		benchmarks: honeycombAPIKeyFindBenchmarks,
	},
	{
		name:    "huggingface-user-access-token",
		pattern: HuggingFaceUserAccessToken,
		ref:     referenceHuggingFaceUserAccessTokenFind,
		samples: []string{
			"HF_TOKEN=hf_0123456789abcdef0123456789abcdef01",
			"hf_0123456789ABCDEF0123456789ABCDEF01",
			"hf_0123456789abcdef0123456789abcdefhf_0123456789abcdef0123456789abcdef01",
			"hf_0123456789abchf_0123456789abcdef0123456789abcdef01",
			"hf_0123456789abcdef0123456789abcdef01hf_0123456789abcdef0123456789abcdef01",
		},
		anchors:    []string{"hf_0123"},
		benchmarks: huggingFaceUserAccessTokenFindBenchmarks,
	},
	{
		name:    "jwt",
		pattern: JWT,
		ref:     referenceJWTFind,
		samples: []string{
			"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhYmMifQ.0123456789abcdef",
			"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhYmMifQ.",
			"eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0.encKEY123.iv12345.ciphertextABC.authTAGxyz",
			"eyIwIjoxLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhYmMifQ.0123456789abcdef",
		},
		anchors:    []string{"ey.ey.ey"},
		benchmarks: jwtFindBenchmarks,
	},
	{
		name:    "klaviyo-private-api-key",
		pattern: KlaviyoPrivateAPIKey,
		ref:     referenceKlaviyoPrivateAPIKeyFind,
		samples: []string{
			"KLAVIYO_API_KEY=pk_0123456789abcdefghijklmnopqrstuvwx",
			"pk_012345_0123456789abcdefghijklmnopqrstuvwx",
			"pk_0123456789abcdefghijklmnopqrstuvwxyz",
			"pk_0123456789abcdefghijklmnopqrstuvwxpk_0123456789abcdefghijklmnopqrstuvwx",
		},
		anchors:    []string{"pk_0123", "pk_012345_0123"},
		benchmarks: klaviyoPrivateAPIKeyFindBenchmarks,
	},
	{
		name:    "langfuse-secret-key",
		pattern: LangfuseSecretKey,
		ref:     referenceLangfuseSecretKeyFind,
		samples: []string{
			"LANGFUSE_SECRET_KEY=sk-lf-01234567-89ab-cdef-0123-456789abcdef",
			"sk-lf-01234567-89AB-CDEF-0123-456789ABCDEF",
			"sk-lf-01234567-89ab-cdef-0123-456789abcdef0",
			"sk-lf-01234567-89ab-cdef-0123-456789abcdefsk-lf-01234567-89ab-cdef-0123-456789abcdef",
		},
		anchors:    []string{"sk-lf-01234567"},
		benchmarks: langfuseSecretKeyFindBenchmarks,
	},
	{
		name:    "langsmith-api-key",
		pattern: LangSmithAPIKey,
		ref:     referenceLangSmithAPIKeyFind,
		samples: []string{
			"LANGSMITH_API_KEY=lsv2_pt_0123456789abcdefghijklmnopqrstuv_0123456789",
			"lsv2_sk_0123456789ABCDEFGHIJKLMNOPQRSTUV_0123456789",
			"lsv2_pt_0123456789abcdefghijklmnopqrstuvw_0123456789",
			"lsv2_pt_0123456789abcdefghijklmnopqrstuv_0123456789lsv2_pt_0123456789abcdefghijklmnopqrstuv_0123456789",
			"lsv2_pt_0123456789abcdefghijklmnopqrlsv2_pt_0123456789abcdefghijklmnopqrstuv_0123456789",
		},
		anchors:    []string{"lsv2_pt_0123456789abcdefghijklmnopqr"},
		benchmarks: langSmithAPIKeyFindBenchmarks,
	},
	{
		name:    "linear-api-key",
		pattern: LinearAPIKey,
		ref:     referenceLinearAPIKeyFind,
		samples: []string{
			"LINEAR_API_KEY=lin_api_0123456789abcdefghijklmnopqrstuvwxyz0123",
			"lin_api_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123",
			"lin_api_0123456789abcdefghijklmnopqrstuvwxyz01234",
			"lin_api_0123456789abcdefghijklmnopqrstuvwxyz0lin_api_0123456789abcdefghijklmnopqrstuvwxyz0123",
		},
		anchors:    []string{"lin_api_0"},
		benchmarks: linearAPIKeyFindBenchmarks,
	},
	{
		name:    "mailchimp-api-key",
		pattern: MailchimpAPIKey,
		ref:     referenceMailchimpAPIKeyFind,
		samples: []string{
			"MAILCHIMP_API_KEY=0123456789abcdef0123456789abcdef-us19",
			"0123456789abcdef0123456789abcdef-us6",
			"0f9a0123456789abcdef0123456789f0-us19",
			"g0123456789abcdef0123456789abcdef-us19",
			"0123456789abcdef0123456789abcdef-us19 0123456789abcdef0123456789abcdef-us6",
		},
		anchors:    []string{"-us", "0123456789abcdef0123456789abcdef-us"},
		benchmarks: mailchimpAPIKeyFindBenchmarks,
	},
	{
		name:    "mailersend-api-token",
		pattern: MailerSendAPIToken,
		ref:     referenceMailerSendAPITokenFind,
		samples: []string{
			"MAILERSEND_API_TOKEN=mlsn.0123456789abcdefghijklmnopqrst",
			"mlsn.0123456789ABCDEFGHIJKLMNOPQRST",
			"mlsn.0123456789abcdefghijklmnopqrstuvwxyz",
			"mlsn.0123456789abcdefghijklmnopqrstmlsn.0123456789ABCDEFGHIJKLMNOPQRST",
		},
		anchors:    []string{"mlsn.0"},
		benchmarks: mailerSendAPITokenFindBenchmarks,
	},
	{
		name:    "neon-api-key",
		pattern: NeonAPIKey,
		ref:     referenceNeonAPIKeyFind,
		samples: []string{
			"NEON_API_KEY=napi_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"napi_0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			"napi_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
			"napi_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abnapi_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"napi_0123456789abcdef"},
		benchmarks: neonAPIKeyFindBenchmarks,
	},
	{
		name:    "netlify-auth-token",
		pattern: NetlifyAuthToken,
		ref:     referenceNetlifyAuthTokenFind,
		samples: []string{
			"NETLIFY_AUTH_TOKEN=nfp_0123456789abcdefghijklmnopqrstuvwxyz",
			"nfc_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
			"nfb_0123456789abcdefghijklmnopqrstuvwxyz0",
			"nfp_0123456789abcdefghijklmnopqrstuvwnfp_0123456789abcdefghijklmnopqrstuvwxyz",
		},
		anchors:    []string{"nfp_0123", "nfb_0123"},
		benchmarks: netlifyAuthTokenFindBenchmarks,
	},
	{
		name:    "newrelic-user-key",
		pattern: NewRelicUserKey,
		ref:     referenceNewRelicUserKeyFind,
		samples: []string{
			"NEW_RELIC_API_KEY=NRAK-0123456789ABCDEFGHIJKLMNOPQ",
			"NRAA-0123456789abcdef0123456789a",
			"NRAK-0123456789ABCDEFGHIJKLMNRAK-0123456789ABCDEFGHIJKLMNOPQ",
			"NRAK-0123456789ABCDEFGHIJKLMNOPQRS",
			"NRAK-0123456789ABCDEFGHIJKLMNOPQNRAA-0123456789abcdef0123456789a",
		},
		anchors:    []string{"NRAK-0123456789ABCDEF", "NRAA-0123456789abcdef"},
		benchmarks: newRelicUserKeyFindBenchmarks,
	},
	{
		name:    "notion-api-token",
		pattern: NotionAPIToken,
		ref:     referenceNotionAPITokenFind,
		samples: []string{
			"NOTION_TOKEN=ntn_0123456789abcdef0123456789abcdef0123456789abcd",
			"secret_0123456789abcdef0123456789abcdef0123456789a",
			"ntn_0123456789ABCDEF0123456789ABCDEF0123456789ABCD",
			"ntn_0123456789abcdef0123456789abcdef0123456789antn_0123456789abcdef0123456789abcdef0123456789abcd",
			"secret_0123456789abcdef0123456789abcdef01234secret_0123456789abcdef0123456789abcdef0123456789a",
		},
		anchors:    []string{"ntn_0123", "secret_0123"},
		benchmarks: notionAPITokenFindBenchmarks,
	},
	{
		name:    "npm-access-token",
		pattern: NPMAccessToken,
		ref:     referenceNPMAccessTokenFind,
		samples: []string{
			"NPM_TOKEN=npm_0123456789abcdefghijklmnopqrstuvwxyz",
			"npm_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
			"npm_0123456789abcdefghijklmnopqrstuvwxyz0",
			"npm_0123456789abcdefghijklmnopqrstuvwnpm_0123456789abcdefghijklmnopqrstuvwxyz",
		},
		anchors:    []string{"npm_0123"},
		benchmarks: npmAccessTokenFindBenchmarks,
	},
	{
		name:    "1password-service-account-token",
		pattern: OnePasswordServiceAccountToken,
		ref:     referenceOnePasswordServiceAccountTokenFind,
		samples: []string{
			"OP_SERVICE_ACCOUNT_TOKEN=ops_eyJ0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abc",
			"ops_eyJ0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab-0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab_0123456789abcdef0123456789abcdef012",
			"ops_eyJ0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abc",
			"ops_eyJops_eyJ0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abc",
		},
		anchors:    []string{"ops_eyJ0123456789abcdef"},
		benchmarks: onePasswordServiceAccountTokenFindBenchmarks,
	},
	{
		name:    "onesignal-api-key",
		pattern: OneSignalAPIKey,
		ref:     referenceOneSignalAPIKeyFind,
		samples: []string{
			"ONESIGNAL_APP_API_KEY=os_v2_app_234567abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567a",
			"os_v2_org_234567abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567a",
			"os_v2_app_234567abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567ab",
			"os_v2_app_234567abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567aos_v2_org_234567abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567a",
		},
		anchors:    []string{"os_v2_app_234567", "os_v2_org_234567"},
		benchmarks: oneSignalAPIKeyFindBenchmarks,
	},
	{
		name:    "openai-api-key",
		pattern: OpenAIAPIKey,
		ref:     referenceOpenAIAPIKeyFind,
		samples: []string{
			"OPENAI_API_KEY=sk-proj-0123456789abcdefT3BlbkFJ0123456789abcdef",
			"sk-svcacct-0123456789abcdefT3BlbkFJ0123456789abcdef",
			"sk-admin-0123456789abcdefT3BlbkFJ0123456789abcdef",
			"sk-0123456789abcdefT3BlbkFJ0123456789abcdef",
			"sk-proj-0123456789abcdef-0123456789abcdef_T3BlbkFJ0123456789abcdef",
			"sk-sk-proj-0123456789abcdefT3BlbkFJ0123456789abcdef",
		},
		anchors:    []string{"sk-T3BlbkF"},
		benchmarks: openAIAPIKeyFindBenchmarks,
	},
	{
		name:    "openrouter-api-key",
		pattern: OpenRouterAPIKey,
		ref:     referenceOpenRouterAPIKeyFind,
		samples: []string{
			"OPENROUTER_API_KEY=sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"sk-or-v1-0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			"sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
			"sk-or-v1-sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefsk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"sk-or-v1-0"},
		benchmarks: openRouterAPIKeyFindBenchmarks,
	},
	{
		name:    "ory-api-key",
		pattern: OryAPIKey,
		ref:     referenceOryAPIKeyFind,
		samples: []string{
			"ORY_API_KEY=ory_pat_0123456789abcdef0123456789abcdef",
			"ory_apikey_0123456789ABCDEF0123456789ABCDEF",
			"ory_wak_0123456789abcdef0123456789abcdef0",
			"ory_pat_0123456789abcdef0123456789abcdefory_pat_0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"ory_pat_0123", "ory_apikey_0123", "ory_wak_0123"},
		benchmarks: oryAPIKeyFindBenchmarks,
	},
	{
		name:    "paddle-api-key",
		pattern: PaddleAPIKey,
		ref:     referencePaddleAPIKeyFind,
		samples: []string{
			"PADDLE_API_KEY=pdl_live_apikey_0123456789abcdef0123456789_0123456789abcdef012345_012",
			"pdl_sdbx_apikey_0123456789abcdef0123456789_0123456789abcdef012345_012",
			"pdl_live_apikey_0123456789abcdef0123456789_0123456789ABCDEF012345_01A",
			"pdl_live_apikey_0123456789abcdef0123456789_0123456789abcdef012pdl_live_apikey_0123456789abcdef0123456789_0123456789abcdef012345_012",
			"pdl_live_apikey_0123456789abcdef0123456789_0123456789abcdef012345_012pdl_sdbx_apikey_0123456789abcdef0123456789_0123456789abcdef012345_012",
		},
		anchors:    []string{"pdl_live_apikey_0123456789abcdef", "pdl_sdbx_apikey_0123456789abcdef"},
		benchmarks: paddleAPIKeyFindBenchmarks,
	},
	{
		name:    "perplexity-api-key",
		pattern: PerplexityAPIKey,
		ref:     referencePerplexityAPIKeyFind,
		samples: []string{
			"PERPLEXITY_API_KEY=pplx-0123456789abcdefghijklmnopqrstuvwxyz0123456789ab",
			"pplx-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789AB",
			"pplx-0123456789abcdefghijklmnopqrstuvwxyz0123456789abc",
			"pplx-0123456789abcdefghijklmnopqrstuvwxyz01234567pplx-0123456789abcdefghijklmnopqrstuvwxyz0123456789ab",
		},
		anchors:    []string{"pplx-0"},
		benchmarks: perplexityAPIKeyFindBenchmarks,
	},
	{
		name:    "pinecone-api-key",
		pattern: PineconeAPIKey,
		ref:     referencePineconeAPIKeyFind,
		samples: []string{
			"PINECONE_API_KEY=pcsk_012345_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
			"pckey_012345_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
			"pcsk_01234_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
			"pcsk_012345_0123456789abcdef0123456789abcdef0123456789abcdef0123456789apcsk_012345_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
			"pcsk_012345_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdepcsk_012345_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
		},
		anchors:    []string{"pcsk_012345_0123456789abcdef", "pckey_012345_0123456789abcdef"},
		benchmarks: pineconeAPIKeyFindBenchmarks,
	},
	{
		name:    "planetscale-token",
		pattern: PlanetScaleToken,
		ref:     referencePlanetScaleTokenFind,
		samples: []string{
			"PLANETSCALE_SERVICE_TOKEN=pscale_tkn_0123456789abcdef0123456789abcdef0123456789a",
			"pscale_oauth_0123456789abcdef0123456789abcdef0123456789a",
			"pscale_oauth_refresh_0123456789abcdef0123456789abcdef0123456789a",
			"pscale_tkn_0123456789abcdef-0123456789abcdef_012345678",
			"pscale_tkn_pscale_tkn_0123456789abcdef0123456789abcdef0123456789a",
		},
		anchors:    []string{"pscale_tkn_"},
		benchmarks: planetScaleTokenFindBenchmarks,
	},
	{
		name:    "polar-organization-access-token",
		pattern: PolarOrganizationAccessToken,
		ref:     referencePolarOrganizationAccessTokenFind,
		samples: []string{
			"POLAR_ACCESS_TOKEN=polar_oat_0123456789abcdefghijklmnopqrstuvwxyz0123456",
			"polar_oat_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456",
			"polar_oat_polar_oat_0123456789abcdefghijklmnopqrstuvwxyz0123456",
			"polar_oat_0123456789abcdefghijklmnopqrstuvwxyz01polar_oat_0123456789abcdefghijklmnopqrstuvwxyz0123456",
			"polar_oat_0123456789abcdefghijklmnopqrstuvwxyz0123456polar_oat_0123456789abcdefghijklmnopqrstuvwxyz0123456",
		},
		anchors:    []string{"polar_oat_0123456789abcdef"},
		benchmarks: polarOrganizationAccessTokenFindBenchmarks,
	},
	{
		name:    "posthog-personal-api-key",
		pattern: PostHogPersonalAPIKey,
		ref:     referencePostHogPersonalAPIKeyFind,
		samples: []string{
			"POSTHOG_PERSONAL_API_KEY=phx_0123456789abcdefghijklmnopqrstuvwxyz01234",
			"phx_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
			"phx_0123456789abcdefghijklmnopqrstuvwxyz0123456789ab",
			"phx_0123456789abcdefghijklmnopqrstuvwxyz01phx_0123456789abcdefghijklmnopqrstuvwxyz01234",
		},
		anchors:    []string{"phx_0"},
		benchmarks: postHogPersonalAPIKeyFindBenchmarks,
	},
	{
		name:    "postman-api-key",
		pattern: PostmanAPIKey,
		ref:     referencePostmanAPIKeyFind,
		samples: []string{
			"POSTMAN_API_KEY=PMAK-0123456789abcdef01234567-0123456789abcdef0123456789abcdef01",
			"PMAK-0123456789ABCDEF01234567-0123456789ABCDEF0123456789ABCDEF01",
			"PMAK-0123456789abcdefghijklmn-0123456789abcdefghijklmnopqrstuvwx",
			"PMAK-PMAK-0123456789abcdef01234567-0123456789abcdef0123456789abcdef01",
			"PMAK-0123456789abcdef01234567-0123456789abcdef0123456789abcdPMAK-0123456789abcdef01234567-0123456789abcdef0123456789abcdef01",
		},
		anchors:    []string{"PMAK-0123456789"},
		benchmarks: postmanAPIKeyFindBenchmarks,
	},
	{
		name:    "prefect-api-key",
		pattern: PrefectAPIKey,
		ref:     referencePrefectAPIKeyFind,
		samples: []string{
			"PREFECT_API_KEY=pnu_0123456789abcdefghijklmnopqrstuvwxyz",
			"pnb_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
			"pnu_0123456789abcdefghijklmnopqrstuvwxyz0",
			"pnu_0123456789abcdefghijklmnopqrstuvwpnu_0123456789abcdefghijklmnopqrstuvwxyz",
		},
		anchors:    []string{"pnu_0123", "pnb_0123"},
		benchmarks: prefectAPIKeyFindBenchmarks,
	},
	{
		name:    "private-key",
		pattern: PrivateKey,
		ref:     referencePrivateKeyFind,
		samples: []string{
			"-----BEGIN PRIVATE KEY-----\n0123456789abcdef\n-----END PRIVATE KEY-----",
			"-----BEGIN OPENSSH PRIVATE KEY-----\n0123456789abcdef\n-----END OPENSSH PRIVATE KEY-----",
			"-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\n0123456789abcdef\n=0123\n-----END PGP PRIVATE KEY BLOCK-----",
			`{"private_key":"-----BEGIN PRIVATE KEY-----\n0123456789abcdef\n-----END PRIVATE KEY-----\n"}`,
			"-----BEGIN PRIVATE KEY-----\r\n0123456789abcdef\r\n-----END PRIVATE KEY-----",
			"-----BEGIN PRIVATE KEY-----\n0123456789abcdef",
		},
		anchors:    []string{"-----BEGIN PRIVATE KEY-----"},
		benchmarks: privateKeyFindBenchmarks,
	},
	{
		name:    "pulumi-access-token",
		pattern: PulumiAccessToken,
		ref:     referencePulumiAccessTokenFind,
		samples: []string{
			"PULUMI_ACCESS_TOKEN=pul-0123456789abcdef0123456789abcdef01234567",
			"pul-0123456789abcdef0123456789abcdef01234567",
			"pul-0123456789abcdef0123456789abcdef012345670",
			"pul-pul-0123456789abcdef0123456789abcdef01234567",
			"pul-0123456789abcdef0123456789abcdef01234567pul-0123456789abcdef0123456789abcdef01234567",
		},
		anchors:    []string{"pul-0123456789"},
		benchmarks: pulumiAccessTokenFindBenchmarks,
	},
	{
		name:    "pypi-api-token",
		pattern: PyPIAPIToken,
		ref:     referencePyPIAPITokenFind,
		samples: []string{
			"PYPI_API_TOKEN=pypi-AgEIcHlwaS5vcmc0123456789abcdef0123456789abcdef0123456789abcdef",
			"pypi-AgENdGVzdC5weXBpLm9yZw0123456789abcdef0123456789abcdef0123456789abcdef",
			"pypi-AgEEeC5pbw0123456789abcdef0123456789abcdef0123456789abcdef",
			"pypi-AgE0123456789abcdef0123456789abcdef0123456789abcde",
			"pypi-AgEpypi-AgEIcHlwaS5vcmc0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"pypi-AgE"},
		benchmarks: pypiAPITokenFindBenchmarks,
	},
	{
		name:    "render-api-key",
		pattern: RenderAPIKey,
		ref:     referenceRenderAPIKeyFind,
		samples: []string{
			"RENDER_API_KEY=rnd_0123456789abcdef0123456789ab",
			"rnd_0123456789ABCDEF0123456789AB",
			"rnd_0123456789abcdef0123456789abc",
			"rnd_0123456789abcdef0123456789rnd_0123456789abcdef0123456789ab",
		},
		anchors:    []string{"rnd_0123456789abcdef"},
		benchmarks: renderAPIKeyFindBenchmarks,
	},
	{
		name:    "replicate-api-token",
		pattern: ReplicateAPIToken,
		ref:     referenceReplicateAPITokenFind,
		samples: []string{
			"REPLICATE_API_TOKEN=r8_0123456789abcdef0123456789abcdef01234",
			"r8_0123456789ABCDEF0123456789ABCDEF01234",
			"r8_0123456789abcdef0123456789abcdef012r8_0123456789abcdef0123456789abcdef01234",
			"r8_0123456789abcr8_0123456789abcdef0123456789abcdef01234",
			"r8_0123456789abcdef0123456789abcdef01234r8_0123456789abcdef0123456789abcdef01234",
		},
		anchors:    []string{"r8_0123"},
		benchmarks: replicateAPITokenFindBenchmarks,
	},
	{
		name:    "resend-api-key",
		pattern: ResendAPIKey,
		ref:     referenceResendAPIKeyFind,
		samples: []string{
			"RESEND_API_KEY=re_01234567_0123456789abcdef01234567",
			"re_01234567_0123456789ABCDEF01234567",
			"re_01234567_0123456789abcdef012345re_01234567_0123456789abcdef01234567",
			"re_01234re_01234567_0123456789abcdef01234567",
			"re_01234567_0123456789abcdef01234567re_01234567_0123456789abcdef01234567",
		},
		anchors:    []string{"re_0123"},
		benchmarks: resendAPIKeyFindBenchmarks,
	},
	{
		name:    "rubygems-api-key",
		pattern: RubyGemsAPIKey,
		ref:     referenceRubyGemsAPIKeyFind,
		samples: []string{
			"RUBYGEMS_API_KEY=rubygems_0123456789abcdef0123456789abcdef0123456789abcdef",
			"rubygems_abcdef0123456789abcdef0123456789abcdef0123456789",
			"rubygems_rubygems_0123456789abcdef0123456789abcdef0123456789abcdef",
			"rubygems_0123456789abcdef0123456789abcdef0123456789abcdefrubygems_0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"rubygems_0123"},
		benchmarks: rubyGemsAPIKeyFindBenchmarks,
	},
	{
		name:    "sendgrid-api-key",
		pattern: SendGridAPIKey,
		ref:     referenceSendGridAPIKeyFind,
		samples: []string{
			"SENDGRID_API_KEY=SG.0123456789abcdefghijkl.0123456789abcdefghijklmnopqrstuvwxyzABCDEFG",
			"SG.0123456789abcdef-hij_l.0123456789abcdefghijklmnopqrstuvwxy-ABCDE_G",
			"SG.0123456789abcdefghijkl.0123456789abcdefghijklmnopqrstuvwxyzABCDESG.0123456789abcdefghijkl.0123456789abcdefghijklmnopqrstuvwxyzABCDEFG",
			"SG.0123456789abcdefghijkl.0123456789abcdefghijklmnopqrstuvwxyzABCDEFGSG.0123456789abcdefghijkl.0123456789abcdefghijklmnopqrstuvwxyzABCDEFG",
		},
		anchors:    []string{"SG.0.0"},
		benchmarks: sendGridAPIKeyFindBenchmarks,
	},
	{
		name:    "sentry-auth-token",
		pattern: SentryAuthToken,
		ref:     referenceSentryAuthTokenFind,
		samples: []string{
			"SENTRY_AUTH_TOKEN=sntryu_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"sntrya_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"sntryi_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"sntrys_0123456789abcdefghijklmnopqrstuv_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG",
			"sntrys_0123456789abcdefghijklmnopqrst==_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG",
			"sntrys_0123456789abcdefghijklmnopqrs+/v_0123456789abcdefghijklmnopqrstuvwxyzABCDE+/",
			"sntrys_0123456789abcdef0123456789sntrys_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG",
			"sntrys_0123456789abcdef0123456789sntryu_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"sntrys_", "sntryu_"},
		benchmarks: sentryAuthTokenFindBenchmarks,
	},
	{
		name:    "shippo-api-token",
		pattern: ShippoAPIToken,
		ref:     referenceShippoAPITokenFind,
		samples: []string{
			"SHIPPO_API_TOKEN=shippo_live_0123456789abcdef0123456789abcdef01234567",
			"shippo_test_0123456789ABCDEF0123456789ABCDEF01234567",
			"shippo_live_0123456789abcdef0123456789abcdef012345670",
			"shippo_live_0123456789abcdef0123456789abcdef01234567shippo_test_0123456789abcdef0123456789abcdef01234567",
		},
		anchors:    []string{"shippo_live_0123", "shippo_test_0123"},
		benchmarks: shippoAPITokenFindBenchmarks,
	},
	{
		name:    "shopify-access-token",
		pattern: ShopifyAccessToken,
		ref:     referenceShopifyAccessTokenFind,
		samples: []string{
			"SHOPIFY_ACCESS_TOKEN=shpat_0123456789abcdef0123456789abcdef",
			"shpca_0123456789abcdef0123456789abcdef",
			"shppa_0123456789abcdef0123456789abcdef",
			"shpat_0123456789ABCDEF0123456789ABCDEF",
			"shpat_shpat_0123456789abcdef0123456789abcdef",
			"shpat_0123456789abcdef0123456789abcdefshppa_0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"shpat_0123456", "shpca_0123456", "shppa_0123456"},
		benchmarks: shopifyAccessTokenFindBenchmarks,
	},
	{
		name:    "shopify-app-secret-key",
		pattern: ShopifyAppSecretKey,
		ref:     referenceShopifyAppSecretKeyFind,
		samples: []string{
			"SHOPIFY_API_SECRET=shpss_0123456789abcdef0123456789abcdef",
			"shpss_0123456789abcdef0123456789abcdef",
			"shpss_0123456789ABCDEF0123456789ABCDEF",
			"shpss_shpss_0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"shpss_0123456"},
		benchmarks: shopifyAppSecretKeyFindBenchmarks,
	},
	{
		name:    "slack-token",
		pattern: SlackToken,
		ref:     referenceSlackTokenFind,
		samples: []string{
			"SLACK_BOT_TOKEN=xoxb-0123456789ab-0123456789abc-0123456789abcdefghijklmn",
			"xoxp-0123456789ab-0123456789abc-0123456789abcd-0123456789abcdef0123456789abcdef",
			"xapp-1-A0123456789-0123456789abc-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"xwfp-0123456789ab-0123456789abcdefghijklmn",
			"xoxe-1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"xoxe.xoxb-1-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"xoxb-xoxb-xoxb-xoxb-0123456789abcdefghijklmn",
		},
		anchors:    []string{"xoxb-0"},
		benchmarks: slackTokenFindBenchmarks,
	},
	{
		name:    "sonarqube-token",
		pattern: SonarQubeToken,
		ref:     referenceSonarQubeTokenFind,
		samples: []string{
			"SONAR_TOKEN=squ_0123456789abcdef0123456789abcdef01234567",
			"sqa_0123456789abcdef0123456789abcdef01234567",
			"sqp_0123456789abcdef0123456789abcdef01234567",
			"sqb_0123456789abcdef0123456789abcdef01234567",
			"squ_0123456789abcdef0123456789abcdef01234567sqa_0123456789abcdef0123456789abcdef01234567",
		},
		anchors:    []string{"squ_0123456789abcdef"},
		benchmarks: sonarQubeTokenFindBenchmarks,
	},
	{
		name:    "sourcegraph-access-token",
		pattern: SourcegraphAccessToken,
		ref:     referenceSourcegraphAccessTokenFind,
		samples: []string{
			"SRC_ACCESS_TOKEN=sgp_0123456789abcdef0123456789abcdef01234567",
			"sgp_0123456789abcdef_0123456789abcdef0123456789abcdef01234567",
			"sgp_local_0123456789abcdef0123456789abcdef01234567",
			"sgp_0123456789ABCDEF0123456789ABCDEF01234567",
			"sgp_sgp_0123456789abcdef0123456789abcdef01234567",
			"sgp_0123456789abcdef0123456789abcdef01234567sgp_local_0123456789abcdef0123456789abcdef01234567",
		},
		anchors:    []string{"sgp_0123", "sgp_local_0123", "sgp_0123456789abcdef_0123"},
		benchmarks: sourcegraphAccessTokenFindBenchmarks,
	},
	{
		name:    "stripe-publishable-key",
		pattern: StripePublishableKey,
		ref:     referenceStripePublishableKeyFind,
		samples: []string{
			"STRIPE_PUBLISHABLE_KEY=pk_live_0123456789abcdef01234567",
			"pk_test_0123456789abcdef01234567",
			"pk_live_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef012",
			"sk_live_0123456789abcdef01234567_pk_test_0123456789abcdef01234567",
		},
		anchors:    []string{"pk_live_", "pk_test_"},
		benchmarks: stripePublishableKeyFindBenchmarks,
	},
	{
		name:    "stripe-secret-key",
		pattern: StripeSecretKey,
		ref:     referenceStripeSecretKeyFind,
		samples: []string{
			"STRIPE_SECRET_KEY=sk_live_0123456789abcdef01234567",
			"sk_test_0123456789abcdef01234567",
			"rk_live_0123456789abcdef01234567",
			"rk_test_0123456789abcdef01234567",
			"sk_org_0123456789abcdef01234567",
			"sk_org_live_0123456789abcdef01234567",
			"sk_live_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef012",
			"sk_live_0123456789abcdef01234567pk_test_0123456789abcdef01234567",
		},
		anchors:    []string{"sk_live_", "sk_test_"},
		benchmarks: stripeSecretKeyFindBenchmarks,
	},
	{
		name:    "stripe-webhook-signing-secret",
		pattern: StripeWebhookSigningSecret,
		ref:     referenceStripeWebhookSigningSecretFind,
		samples: []string{
			"STRIPE_WEBHOOK_SECRET=whsec_0123456789abcdef0123456789abcdef",
			"whsec_0123456789ABCDEF0123456789ABCDEF",
			"whsec_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"whsec_0123456789abcdef0123456789awhsec_0123456789abcdef0123456789abcdef",
			"whsec_0123456789abcdef0123456789abcdefwhsec_0123456789ABCDEF0123456789ABCDEF",
		},
		anchors:    []string{"whsec_0123"},
		benchmarks: stripeWebhookSigningSecretFindBenchmarks,
	},
	{
		name:    "supabase-access-token",
		pattern: SupabaseAccessToken,
		ref:     referenceSupabaseAccessTokenFind,
		samples: []string{
			"SUPABASE_ACCESS_TOKEN=sbp_0123456789abcdef0123456789abcdef01234567",
			"sbp_oauth_0123456789abcdef0123456789abcdef01234567",
			"sbp_0123456789abcdef0123456789abcdef01234567sbp_oauth_0123456789abcdef0123456789abcdef01234567",
			"sbp_sbp_0123456789abcdef0123456789abcdef01234567",
		},
		anchors:    []string{"sbp_0123", "sbp_oauth_0123"},
		benchmarks: supabaseAccessTokenFindBenchmarks,
	},
	{
		name:    "supabase-publishable-key",
		pattern: SupabasePublishableKey,
		ref:     referenceSupabasePublishableKeyFind,
		samples: []string{
			"SUPABASE_PUBLISHABLE_KEY=sb_publishable_0123456789abcdef012345_01234567",
			"sb_publishable_0123456789abcdef012345_01234567",
			"sb_publishable_0123456789abcdef012345_01234567sb_publishable_0123456789abcdef012345_01234567",
			"sb_publishable_sb_publishable_0123456789abcdef012345_01234567",
		},
		anchors:    []string{"sb_publishable_0123"},
		benchmarks: supabasePublishableKeyFindBenchmarks,
	},
	{
		name:    "supabase-secret-key",
		pattern: SupabaseSecretKey,
		ref:     referenceSupabaseSecretKeyFind,
		samples: []string{
			"SUPABASE_SECRET_KEY=sb_secret_0123456789abcdef012345_01234567",
			"sb_secret_0123456789abcdef012345_01234567",
			"sb_secret_0123456789abcdef012345_01234567sb_secret_0123456789abcdef012345_01234567",
			"sb_secret_sb_secret_0123456789ab_012345670_01234567",
		},
		anchors:    []string{"sb_secret_0123"},
		benchmarks: supabaseSecretKeyFindBenchmarks,
	},
	{
		name:    "tailscale-key",
		pattern: TailscaleKey,
		ref:     referenceTailscaleKeyFind,
		samples: []string{
			"TS_AUTHKEY=tskey-auth-0123456789ab-0123456789abcdef",
			"tskey-api-0123456789ab-0123456789abcdef",
			"tskey-client-0123456789ab-0123456789abcdef",
			"tskey-scim-0123456789ab-0123456789abcdef",
			"tskey-webhook-0123456789ab-0123456789abcdef",
			"tskey-auth-0123456789AB-0123456789ABCDEF",
			"tskey-auth-0-1",
			"tskey-api-tskey-auth-0-1",
			"tskey-auth-0123456789ab-0123456789abcdef tskey-api-0123456789AB-0123456789ABCDEF",
			"tskey-auth-0123456789ab-0123456789abcdef--TL0123456789abcdef-0123456789abcdefghij",
		},
		anchors:    []string{"tskey-auth-0123456789abcdef", "tskey-api-0123456789abcdef"},
		benchmarks: tailscaleKeyFindBenchmarks,
	},
	{
		name:    "telegram-authentication-token",
		pattern: TelegramAuthenticationToken,
		ref:     referenceTelegramAuthenticationTokenFind,
		samples: []string{
			"TELEGRAM_TOKEN=123456789:A0123456789abcdefghijklmnopqrstuvw",
			"https://api.telegram.org/bot123456789:A0123456789abcdefghijklmnopqrstuvwA/sendMessage",
			"1234567890123456:A0123456789abcdefghijklmnopqrstuvwA",
			"123456789:A0123456789abcdefghijklmnopqrstuvw 123456789:A0123456789abcdefghijklmnopqrstuvwA",
			// A token opening inside the secret of the one in front of it, so
			// the two spans overlap and are resolved into one redaction.
			"123456789:A0123456789abcdefghijklmnopqrstuv40:A0123456789abcdefghijklmnopqrstuvw",
		},
		anchors:    []string{"123456789:A0123456789abcdef"},
		benchmarks: telegramAuthenticationTokenFindBenchmarks,
	},
	{
		name:    "tencentcloud-secret-id",
		pattern: TencentCloudSecretID,
		ref:     referenceTencentCloudSecretIDFind,
		samples: []string{
			"TENCENTCLOUD_SECRET_ID=AKID0123456789abcdefghijklmnopqrstuv",
			"AKID0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr",
			"AKID0123456789abcdef-123456789abcdef_123456789abcdefghijklmnopqrstuv",
			// A SecretId opening inside the body of the one in front of it, so
			// the two spans overlap and are resolved into one redaction.
			"AKIDAKID0123456789abcdefghijklmnopqrstuv",
			"AKID0123456789abcdefghijklmnopqrstuvAKID0123456789abcdefghijklmnopqrstuv",
		},
		anchors:    []string{"AKID0123456789abcdefghijklmnopqrstu"},
		benchmarks: tencentCloudSecretIDFindBenchmarks,
	},
	{
		name:    "typeform-personal-access-token",
		pattern: TypeformPersonalAccessToken,
		ref:     referenceTypeformPersonalAccessTokenFind,
		samples: []string{
			"TYPEFORM_TOKEN=tfp_0123456789abcdefghijklmnopqrstuvwxyz0123",
			"tfp_0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklm",
			"tfp_0123456789abcdefghijklmnopqrstuvwxyz0123_456789ab",
			"tfp_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123",
			// A token beginning inside the body of the one in front of it, so
			// the two spans overlap and are resolved into one redaction.
			"tfp_tfp_0123456789abcdefghijklmnopqrstuvwxyz0123",
		},
		anchors:    []string{"tfp_0123456789abcdef"},
		benchmarks: typeformPersonalAccessTokenFindBenchmarks,
	},
	{
		name:    "xai-api-key",
		pattern: XAIAPIKey,
		ref:     referenceXAIAPIKeyFind,
		samples: []string{
			"XAI_API_KEY=xai-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"xai-token-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"xai-0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
			"xai-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
			"xai-0123456789abcxai-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"xai-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefxai-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		anchors:    []string{"xai-0123", "xai-token-0123"},
		benchmarks: xaiAPIKeyFindBenchmarks,
	},
}

// noValueInputs is text no built-in pattern has anything to find in: ordinary
// prose, and the bytes a scan reading one at a time can trip over.
var noValueInputs = []string{
	"",
	"a",
	"there is no credential in this sentence",
	"time=2026-08-17T00:00:00Z level=info msg=\"calling api\"",
	"\x00\x01\x02",
	"\xff\xfe", // not valid UTF-8
	"日本語",
	".",
	"..",
	"_",
	"-",
	"----------------------------------------",
}

// builtinInputAdjacentBytes are what builtinInputs writes straight in front of
// and straight after a whole sample, one input a byte a side. A byte from the
// pattern's own alphabet is what a run closing only at a boundary must not be
// opened or ended by; a byte from no alphabet at all — a digit, a case a hex
// or base62 body excludes, a separator, a multi-byte rune, a byte invalid as
// UTF-8 on its own — is what must open or end the run without leaving half of
// that rune standing beside a span.
//
// Fixed across the whole registry rather than read out of one scan's own
// alphabet, which would test that scan against its own declaration instead of
// against these.
var builtinInputAdjacentBytes = []string{
	"0", "z", "Z", "-", "_", ".", " ", "\n", "日", "\xff",
}

// builtinInputInfixBefore and builtinInputInfixAfter are what builtinInputs
// sandwiches a whole sample in, standing for a value written in the middle of
// a line of prose rather than alone or led into by the name it is assigned
// to.
const (
	builtinInputInfixBefore = "some prose leads into it, "
	builtinInputInfixAfter  = ", and more prose follows it"
)

// builtinInputs returns what a built-in is driven with: text holding no value
// at all, the samples the pattern named, every prefix of each of them, each
// sample with a byte written straight in front of it, each sample with a byte
// written straight after it, and each sample sandwiched in prose.
//
// The prefixes stand for the truncation a log line cut to a column limit
// leaves. A value cut short is where a scan reading past the end of its input,
// or resuming past what it has not consumed, shows itself. The bytes written
// beside a sample and the prose it is sandwiched in stand for what a line
// ordinarily carries beyond a value alone, which no prefix reaches: a prefix
// only ever removes text from the end, so nothing built from one holds a
// sample with anything standing in front of it or after it. The byte in front
// is what LookBehind is for: a scan reading back from a value to decide
// whether it stands there at all is reading exactly this byte.
func builtinInputs(samples []string) []string {
	inputs := slices.Clone(noValueInputs)
	for _, src := range samples {
		for i := range len(src) + 1 {
			inputs = append(inputs, src[:i])
		}
		for _, c := range builtinInputAdjacentBytes {
			inputs = append(inputs, src+c)
			inputs = append(inputs, c+src)
		}
		inputs = append(inputs, builtinInputInfixBefore+src+builtinInputInfixAfter)
	}
	return inputs
}

// isPatternNameByte reports whether c may appear in the name of a pattern.
// Pattern.Name asks for a name that is stable, lowercase and hyphenated.
func isPatternNameByte(c byte) bool {
	return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-'
}

// Test_builtins_entriesAreFilledIn comes first in this file deliberately, so
// that it is the test which runs before the ones that would otherwise report a
// half-filled entry badly or not at all.
func Test_builtins_entriesAreFilledIn(t *testing.T) {
	// Every field of an entry is what one of the properties below is driven
	// from, and leaving a field out does not fail there. Six of the properties
	// read builtinInputs, which falls back to text holding no value where an
	// entry names no samples, and a property with nothing to find holds nothing:
	// a pattern locating only two bytes of a token and wired to the wrong
	// reference passes all six with samples omitted. A missing accessor or
	// reference is worse still, panicking and taking the rest of the package
	// down with it rather than failing one case.
	//
	// So an entry is held to being whole here, where the omission is reported as
	// itself. This is what the claim that a pattern arrives with the properties
	// in force rests on. The benchmarks are held to being named for a reason of
	// their own: BenchmarkBuiltins times what this table names and nothing
	// else, so an entry naming none is a scan nobody times, and go test would
	// not report that by itself — it runs no benchmark at all.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			if b.name == "" {
				t.Error("the entry names no pattern")
			}
			if b.pattern == nil {
				t.Error("the entry carries no accessor")
			}
			if b.ref == nil {
				t.Error("the entry carries no reference")
			}
			if len(b.samples) == 0 {
				t.Error("the entry carries no samples")
			}
			if len(b.anchors) == 0 {
				t.Error("the entry carries no anchors")
			}
			if b.benchmarks == nil {
				t.Error("the entry carries no benchmarks")
			}
		})
	}
}

func Test_builtins_anchorsAreNotValues(t *testing.T) {
	// An anchor stands for a candidate that fails, so nothing may locate a value
	// in one. Against every built-in rather than against its own: the anchors
	// are masked with the whole registry in
	// TestMasker_Mask_withoutMatchDoesNotAllocate, so an anchor that is a value
	// of some other pattern breaks that case exactly as one that is a value of
	// its own does. What breaks there is reported as a redaction — the text it
	// was handed having stopped being text that locates nothing — and it is
	// skipped under the race detector besides, so a run of go test -race alone
	// would report nothing at all. Here the anchor is named.
	patterns := AllBuiltinPatterns()
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			for _, a := range b.anchors {
				for _, p := range patterns {
					if spans, _ := p.Find(a); len(spans) != 0 {
						t.Errorf("%s locates %v in the anchor %q; an anchor stands for a candidate a scan drops", p.Name(), spans, a)
					}
				}
			}
		})
	}
}

func Test_builtins_matchAllBuiltinPatterns(t *testing.T) {
	// The table above and the registry in builtins.go must name the same
	// patterns in the same order. A pattern added to one and forgotten in the
	// other would otherwise either go untested or go unreported by
	// AllBuiltinPatterns, and neither shows anywhere else.
	got := AllBuiltinPatterns()
	if len(got) != len(builtinPatterns) {
		t.Fatalf("AllBuiltinPatterns() reports %d pattern(s), the table holds %d", len(got), len(builtinPatterns))
	}
	for i, b := range builtinPatterns {
		if got[i] != b.pattern() {
			t.Errorf("AllBuiltinPatterns()[%d] is %q, the table holds %q", i, got[i].Name(), b.name)
		}
	}
}

func Test_AllBuiltinPatterns_freshEachCall(t *testing.T) {
	first := AllBuiltinPatterns()
	first[0] = fixed("replaced")
	if second := AllBuiltinPatterns(); second[0] == first[0] {
		t.Error("modifying the returned slice changed what a later call returns")
	}
}

func Test_builtins_name(t *testing.T) {
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			if got := b.pattern().Name(); got != b.name {
				t.Errorf("Name() = %q, want %q", got, b.name)
			}

			// Pattern.Name asks for a name that is stable, lowercase and
			// hyphenated, and a caller keying on one reads it as such, so the
			// convention is held to here rather than left to whoever writes
			// the next name.
			if b.name == "" {
				t.Fatal("the name is empty")
			}
			for _, c := range []byte(b.name) {
				if !isPatternNameByte(c) {
					t.Errorf("name %q holds %q, want lowercase letters, digits and hyphens", b.name, c)
				}
			}
			if strings.HasPrefix(b.name, "-") || strings.HasSuffix(b.name, "-") {
				t.Errorf("name %q opens or closes with a hyphen", b.name)
			}
		})
	}
}

func Test_builtins_sameValueEachCall(t *testing.T) {
	// Match carries the Pattern itself, so a caller comparing one against a
	// built-in must get the same value every call. An accessor returning a
	// pattern built on the spot would compare equal to nothing.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			if first, second := b.pattern(), b.pattern(); first != second {
				t.Error("the accessor returned a different value on a second call")
			}
		})
	}
}

func Test_builtins_locateTheirSamples(t *testing.T) {
	// The properties below say what must hold of a located value, which says
	// nothing at all where a sample holds none. Every sample is held to being
	// what it claims first, so that the rest cannot pass vacuously.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			if len(b.samples) == 0 {
				t.Fatal("the entry carries no samples, so nothing below holds anything")
			}
			for _, src := range b.samples {
				if got, _ := b.pattern().Find(src); len(got) == 0 {
					t.Errorf("Find(%q) located nothing, want a value", src)
				}
			}
		})
	}
}

func Test_builtins_findNothingWithoutAValue(t *testing.T) {
	// The other side of the same coin: a pattern eager enough to fire on prose
	// or on a run of punctuation redacts what a caller wanted to keep, and the
	// per-pattern tables only rule out the false positives their author thought
	// of.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			for _, src := range noValueInputs {
				if got, _ := b.pattern().Find(src); len(got) != 0 {
					t.Errorf("Find(%q) = %v, want no span", src, got)
				}
			}
		})
	}
}

func Test_builtins_reportUsableSpans(t *testing.T) {
	// Find is documented to have spans reaching outside src, and spans whose
	// Start is not less than their End, ignored rather than trusted, and
	// Masker.locate duly drops them. A built-in reporting one would therefore
	// go unnoticed there, so the built-ins are held to reporting none.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			p := b.pattern()
			for _, src := range builtinInputs(b.samples) {
				spans, _ := p.Find(src)
				for _, s := range spans {
					if s.Start < 0 || s.End > len(src) || s.Start >= s.End {
						t.Errorf("Find(%q) reported %v, unusable in %d bytes", src, s, len(src))
					}
				}
			}
		})
	}
}

func Test_builtins_matchTheirReference(t *testing.T) {
	// The fuzz target each pattern keeps holds its scan to its reference on
	// generated input, which only a run with -fuzz reaches beyond the corpus.
	// The same holds on the samples and their prefixes under a plain go test,
	// so that a reference wired up to the wrong pattern, or one left behind by
	// a change to the scan, is caught without fuzzing being run at all.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			if b.ref == nil {
				// Calling through a nil reference panics, which takes the rest
				// of the package down instead of failing this one entry.
				t.Fatalf("the entry for %q carries no reference", b.name)
			}
			p := b.pattern()
			for _, src := range builtinInputs(b.samples) {
				got, _ := p.Find(src)
				want := b.ref(src)
				if !slices.Equal(got, want) {
					t.Errorf("Find(%q) = %v, reference gives %v", src, got, want)
				}
			}
		})
	}
}

func Test_builtins_maskLeavesNothingToFind(t *testing.T) {
	// What Mask returns must hold no value the same patterns can still find out
	// of reach of what it redacted: a built-in that passed a value over
	// entirely leaves it to be found again. A value standing against a
	// redaction is another matter, and so is the rest of one whose front was
	// located; checkSecondPass sets out both and says what holds the second.
	// Each pattern is driven alone and beside the others, because a value one
	// pattern locates whole can be one another locates in part, which is how a
	// stateless installation token holds a JWT.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			maskers := map[string]*Masker{
				"alone":           New(WithPatterns(b.pattern())),
				"with the others": New(WithPatterns(AllBuiltinPatterns()...)),
			}
			for name, m := range maskers {
				t.Run(name, func(t *testing.T) {
					for _, src := range builtinInputs(b.samples) {
						checkSecondPass(t, m, src)
					}
				})
			}
		})
	}
}

func Test_builtins_concurrentUse(t *testing.T) {
	// Pattern is documented safe for concurrent use, and several of the
	// built-in scans carry a cursor as they go, the JWT one a decoder as
	// well. Driving a pattern from many goroutines at once puts what it
	// carries under the race detector, and holds its answer to the one a
	// single goroutine gets.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			p := b.pattern()
			inputs := builtinInputs(b.samples)
			want := make([][]Span, len(inputs))
			for i, src := range inputs {
				want[i], _ = p.Find(src)
			}

			var wg sync.WaitGroup
			for range 16 {
				wg.Go(func() {
					for range 4 {
						for i, src := range inputs {
							if got, _ := p.Find(src); !slices.Equal(got, want[i]) {
								t.Errorf("Find(%q) = %v, want %v", src, got, want[i])
								return
							}
						}
					}
				})
			}
			wg.Wait()
		})
	}
}

func Test_builtins_benchmarkCasesHoldTheirValues(t *testing.T) {
	// A benchmark case states how many values its text holds, and a case whose
	// text stopped holding them — a count the vendor changed, a character class
	// narrowed — would time the scan finding nothing and report that as a
	// speedup, which is the one failure a benchmark cannot report by itself.
	//
	// benchmarkFind checks the same thing before it starts timing, and this is
	// what does not wait for someone to reach for -bench: go test runs no
	// benchmark, so without this a case could be wrong for as long as nobody
	// measured anything.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			if b.benchmarks == nil {
				// Calling through a nil function panics, which takes the rest
				// of the package down instead of failing this one entry.
				t.Fatalf("the entry for %q names no benchmarks", b.name)
			}
			cases := b.benchmarks()
			if len(cases) == 0 {
				t.Fatal("the entry names a benchmark holding no case")
			}
			p := b.pattern()
			for _, c := range cases {
				spans, _ := p.Find(c.src)
				if got := len(spans); got != c.spans {
					t.Errorf("%s: Find located %d value(s) in %d bytes, the case says %d", c.name, got, len(c.src), c.spans)
				}
			}
		})
	}
}

func Test_builtins_scanIsLinear(t *testing.T) {
	// A scan working out again at every candidate what belongs to the run it
	// sits in costs time quadratic in the length of the input, which is the
	// easiest mistake to make in one. Every sample is repeated to a length at
	// which a quadratic scan cannot finish and a linear one is not noticed, so
	// a new pattern is guarded without anyone writing the guard.
	//
	// The inputs crafted against what a particular scan remembers stay with
	// that scan, in Test_JWT_scanIsLinear: nothing generic reaches a header
	// that reads as JSON to its very end.
	// Two mebibytes is what separates the two costs here rather than merely
	// suggesting a difference. Defeating the run cursor the GitHub scan keeps
	// takes a sample repeated to this length from twelve milliseconds to
	// twenty-one seconds, where at a quarter of a mebibyte it takes it only to
	// a third of a second and passes a bound of any use.
	//
	// A deadline, rather than the ratio of two readings Test_MustRegexp_isLinear
	// asserts and gives its own reasons for. A deadline holds where one number
	// lands in the middle of that gap for every case under it, which the table
	// here has and that one has not: no scan in the registry is far from any
	// other per byte. It buys one reading a case where a ratio takes a dozen,
	// over a table as wide as the registry.
	//
	// The number moves with the race detector, which costs the slowest scan of
	// the table about six times — fifty milliseconds without it, three hundred
	// under it — and costs a quadratic one the same. What moves is the limit
	// rather than the size: halving the size would take three quarters off a
	// quadratic scan and only half off a linear one, walking the number out of
	// the middle of the gap it was put in. Either number stands better than
	// twenty times above a linear scan and better than ten below a quadratic
	// one.
	const size = 2 << 20
	limit := 2 * time.Second
	if raceEnabled {
		limit = 8 * time.Second
	}

	// A subtest a pattern, run in parallel with the rest. The limit above has
	// better than twenty times the room a linear scan needs, so the share of a
	// runner a scan is left with when the others are running alongside it does
	// not reach the number; what it would reach is a limit set close enough to
	// tell one linear scan from another, which this is not.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			m := New(WithPatterns(b.pattern()))
			for _, sample := range b.samples {
				// Beside the sample repeated whole, a sample cut in half is
				// repeated too. A value that never completes is what leaves a
				// scan resuming one byte along, candidate after candidate,
				// which is where the quadratic cost lives.
				for _, unit := range []string{sample, sample[:len(sample)/2]} {
					if unit == "" {
						continue
					}
					src := strings.Repeat(unit, size/len(unit)+1)
					start := time.Now()
					_ = m.Mask(src)
					if d := time.Since(start); d > limit {
						t.Errorf("Mask() of %d bytes of %q took %v", len(src), unit, d)
					}
				}
			}
		})
	}
}

// scanIsLinearLimit is how long a scan may take over an input crafted against
// it.
//
// Those inputs run to a mebibyte or two apiece, which a linear scan walks in
// tens of milliseconds and a quadratic one cannot finish. It needs no second
// value under the race detector as the limit above does, because the room
// either side of it is wider: the detector costs a scan about six times, and
// six times the dearest of these inputs is still well inside it.
const scanIsLinearLimit = 2 * time.Second

// checkScanIsLinear drives p over each of the sources, a subtest apiece, and
// holds it to scanIsLinearLimit.
//
// A per-pattern linearity test handing over finished text shares this body and
// keeps its own name and its own sources, the way the fuzz targets share
// fuzzAgainstReference: what is crafted against a scan is what such a test is,
// and it stays in that scan's own file. One whose inputs are built rather than
// written out drives them itself, against the same limit.
func checkScanIsLinear(t *testing.T, p Pattern, sources map[string]string) {
	t.Helper()

	m := New(WithPatterns(p))
	for name, src := range sources {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			_ = m.Mask(src)
			if d := time.Since(start); d > scanIsLinearLimit {
				t.Errorf("Mask() of %d bytes took %v", len(src), d)
			}
		})
	}
}

func Test_builtins_retainSettles(t *testing.T) {
	// What every built-in owes Pattern.Find about the offset it reports: the
	// values in front of it are the values the whole text holds there. A scan
	// settling too much is a value released before it was found, which is the
	// failure this is here for; a scan settling too little costs a stream
	// nothing but the text it holds on to.
	//
	// Every sample is cut at every offset, which is where a scan that forgot
	// the candidate it left open at the end of its input shows itself: the
	// prefix it was handed reaches into a value, and the whole sample is what
	// says where that value really was.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			p := b.pattern()
			for _, src := range builtinInputs(b.samples) {
				for cut := range len(src) + 1 {
					checkRetain(t, p, src, cut)
				}
			}
		})
	}
}

// checkPrefilter holds p to what declaring its openings claims, on a src whose
// three-byte pieces turn those openings away: it locates nothing there, and
// settles exactly where the openings alone leave it. A pattern declaring none
// is never passed over and there is nothing here to hold it to.
//
// It reports whether src was one the openings were turned away on, which is the
// only kind of input it holds anything on. A caller driving a corpus of its own
// counts those, since a check that reaches its claim on none of its inputs
// passes while saying nothing; a target handed one text at a time cannot, since
// a text every pattern admits is a text this has nothing to say about and no
// defect at all.
//
// The filter is handed in rather than built here, because a caller asking every
// pattern about one text would otherwise build the same filter once a pattern.
//
// It marks itself no helper, alone among the checks here. A corpus of a million
// inputs asked of every built-in is sixty-five million calls, and t.Helper at
// that count costs several times the whole of the checking beside it. What a
// helper buys is the caller's line in a failure, and every failure here names
// the pattern and writes the input out, so the line it reports instead is the
// one place either is spelled.
//
// It is what Test_builtins_prefilterAgreesWithFind drives over the inputs the
// registry knows about and FuzzBuiltins_retain over generated text, the way
// checkRetain is shared between a test and a target.
func checkPrefilter(t *testing.T, p Pattern, src string, g *grams) bool {
	b, ok := p.(*builtin)
	if !ok || len(b.opens) == 0 {
		return false
	}
	if gramsHold(g, b.opens) {
		return false
	}
	spans, retain := b.Find(src)

	// The claim every pattern declaring literals makes, and the whole of what
	// makes passing one over safe: a text carrying none of them carries no
	// value of this scan's. It is weaker than the one below — it asks only that
	// a value carry a literal, not that the literals be what a candidate is
	// read back from — and weaker is why a scan can make it without being able
	// to make the other.
	if len(spans) != 0 {
		t.Errorf("%s: Find(%q) located %v, where its literals are turned away", b.Name(), src, spans)
	}

	// And the claim only a pattern declaring a tail makes: what the tail
	// settles is what the scan settles, so a Masker may report the one for the
	// other. A scan pinned by candidates its literals know nothing about
	// settles further back than this and declares no tail, and there is nothing
	// here to hold it to — a Masker never answers for such a scan.
	if b.tail != nil {
		if want := b.tail.start(src); retain != want {
			t.Errorf("%s: Find(%q) settled %d, where its openings alone settle %d", b.Name(), src, retain, want)
		}
	}
	return true
}

func Test_builtins_prefilterAgreesWithFind(t *testing.T) {
	// checkPrefilter above is the claim; this drives it over the inputs the
	// registry knows about, and it is the whole of what makes a Masker safe to
	// act on that claim. A scan opening a candidate on something its own
	// prefixTail does not carry would have its values passed over rather than
	// redacted, and no other test here would report it: every one of them calls
	// Find directly.
	//
	// Every sample and every anchor the registry knows about is driven against
	// every pattern, cut at every offset. A pattern is asked about the openings
	// of the others as well as its own, since what breaks this is text one
	// pattern's filter admits and another's turns away.
	var corpus []string
	for _, b := range builtinPatterns {
		for _, src := range append(builtinInputs(b.samples), b.anchors...) {
			for cut := range len(src) + 1 {
				corpus = append(corpus, src[:cut])
			}
		}
	}

	// The other half of the corpus, and the half a sample cannot be: a piece of
	// a literal standing at the end of the input with a character behind it
	// that no literal of that pattern carries there. It is the one input that
	// separates what the literals settle from what the scan settles — a scan
	// reading its opening forward opens a candidate on the piece and is pinned
	// at it, while the whole literals stand nowhere in the text and settle it
	// further along. Every sample and every anchor is text something was meant
	// to be located in, so none of them is written that way.
	//
	// The pieces are read out of the declarations rather than written out here,
	// so that a literal added anywhere in the registry is one this asks about —
	// a prefix a candidate is read back from, and equally a separator or an
	// opening a pattern declares only to be passed over on. The characters
	// behind them are a handful that no vendor writes a kind or a body with,
	// and one of them, the space, closes a word.
	const lead = "a line of prose, and nothing else at all: "
	for _, b := range builtinPatterns {
		s, ok := b.pattern().(*builtin)
		if !ok {
			continue
		}
		for _, literal := range s.literals {
			for k := 1; k <= len(literal); k++ {
				for _, c := range []string{"0", "z", "Z", "_", "-", ".", " "} {
					corpus = append(corpus, literal[:k]+c, lead+literal[:k]+c)
				}
			}
		}
	}

	// The corpus is walked once and every pattern asked about each input, the
	// other way round from the tests beside this one. What decides it is the
	// filter: it belongs to the input rather than to the pattern, so a pattern
	// on the outside would have the whole corpus filtered once per pattern.
	patterns := make([]Pattern, len(builtinPatterns))
	for i, b := range builtinPatterns {
		patterns[i] = b.pattern()
	}

	// Counted rather than assumed: every check passes on an input the openings
	// admit, by having nothing to say about it. A filter that stopped turning
	// anything away — a hash widened, a prefix shortened past what one can be
	// read from — would leave this whole test green over a Masker passing
	// nothing over. The counts are kept by position rather than by name, since
	// naming them here is a hash of a string at every input of every pattern.
	turnedAway := make([]int, len(patterns))
	for _, src := range corpus {
		var g grams
		g.fill(src)
		for i, p := range patterns {
			if checkPrefilter(t, p, src, &g) {
				turnedAway[i]++
			}
		}
	}

	for i, p := range patterns {
		// A pattern whose literals are none, or are too short for a filter to
		// tell anything about, is never passed over, so there is nothing here
		// to hold it to.
		if len(filterOpens(p)) == 0 {
			continue
		}
		if turnedAway[i] == 0 {
			t.Errorf("%s: its openings were turned away on none of the %d inputs, so nothing was checked of it",
				p.Name(), len(corpus))
		}
	}
}

func Test_builtins_retainIsNotBeyondTheInput(t *testing.T) {
	// checkRetain reports this too, but only for a pattern whose samples reach
	// the offset it got wrong. Every input the registry knows about is driven
	// here instead, so that a scan answering past the end of what it was handed
	// is caught by the entry rather than by the sample.
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			p := b.pattern()
			for _, src := range append(builtinInputs(b.samples), b.anchors...) {
				if _, retain := p.Find(src); retain < 0 || retain > len(src) {
					t.Errorf("Find(%q) settled %d, outside the %d bytes it was given", src, retain, len(src))
				}
			}
		})
	}
}

func Test_builtins_settleWhatIsNoValue(t *testing.T) {
	// The other direction from Test_builtins_retainSettles, and the one that
	// test cannot report: a scan settling too much releases a value, and a
	// scan settling too little holds a stream open. Held text is not merely
	// late — once a stream is holding more than a caller allows, what it holds
	// goes out redacted — so a scan pinned by text that will never become a
	// value turns a log into asterisks.
	//
	// Every prefix of every sample and every anchor is followed here by
	// ordinary lines. Whatever a scan made of the prefix, a space or a line
	// break closes every run and a line of prose is no line of any value, so
	// nothing in the prefix reaches through them and the whole of the input is
	// settled.
	//
	// The tails differ in length, and that is what they are for. Forty lines of
	// prose are longer than any candidate, so a candidate opening in front of
	// them is decided in the whole of what it was handed. A line of one
	// character is shorter than most bodies, so the end of the input falls where
	// a candidate opening in front of it would still be reading its body — yet
	// what is written of it already carries a line break, and with it no value.
	// A scan holding such a candidate rather than reading what is written of it
	// holds a stream on a line that can never become one, which builtin_scan.go
	// says the cost of. That tail comes twice, opening once on a line break and
	// once on a space, so that a scan turning a candidate away at a line break
	// alone, rather than at whatever its alphabet does not hold, fails here
	// all the same.
	tails := []string{
		"\n" + strings.Repeat("a line of prose, and nothing else at all\n", 40),
		"\n!\n",
		" !\n!\n",
	}
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			p := b.pattern()
			for _, input := range append(append([]string{}, b.samples...), b.anchors...) {
				for i := range len(input) + 1 {
					for _, tail := range tails {
						src := input[:i] + tail
						if _, retain := p.Find(src); retain != len(src) {
							t.Errorf("Find(%q + %q) settled %d of %d", input[:i], tail, retain, len(src))
						}
					}
				}
			}
		})
	}
}

func Test_builtins_holdNoFurtherBackThanTheCutCandidate(t *testing.T) {
	// The direction Test_builtins_settleWhatIsNoValue cannot reach. That test
	// follows every prefix with ordinary lines, so its inputs never end
	// inside a candidate and the branch a scan takes when they do — holding a
	// candidate whose written part could still open a value, as builtin_scan.go
	// says — runs in none of its cases. Here the prefix is the end of the input,
	// which is what puts that branch under a test at all.
	//
	// What a scan may hold there is the candidate the end cut short. The
	// text in front of it was settled before that candidate opened, and no
	// continuation reaches back over a line break to change it, so a scan
	// pinned in front of that candidate held more than the end took from
	// it — and a stream would hold, and at its limit redact, text that was
	// never part of any candidate.
	//
	// Where the candidate opens is what the bound has to be, and an anchor is
	// what says so: it is what opens a candidate of this kind with nothing
	// written in front of it, so behind the prose it opens one exactly where
	// the prose ends. A sample cannot say that. Most carry a lead-in — an
	// environment variable name, a word the value is written against — and a
	// candidate opening inside one that the end cuts short is one the scan may
	// hold as well, so the two are driven here under bounds of different
	// strength rather than under one that is wrong for the samples or toothless
	// for the anchors.
	prose := "a line of prose, and nothing else at all\n"
	for _, b := range builtinPatterns {
		t.Run(b.name, func(t *testing.T) {
			p := b.pattern()

			// The candidate opens where the prose ends, so this is the whole of
			// the rule: the candidate and no more.
			for _, anchor := range b.anchors {
				for i := range len(anchor) + 1 {
					src := prose + anchor[:i]
					if _, retain := p.Find(src); retain < len(prose) {
						t.Errorf("Find(prose + %q) settled %d, in front of the candidate opening at %d",
							anchor[:i], retain, len(prose))
					}
				}
			}

			// And the half of it a sample can be held to, over the bodies an
			// anchor is too short to reach: whatever the scan held, it was not
			// text a line break had closed.
			for _, sample := range b.samples {
				for i := range len(sample) + 1 {
					src := prose + sample[:i]
					if _, retain := p.Find(src); retain < len(prose) {
						t.Errorf("Find(prose + %q) settled %d, in front of the %d bytes of prose handed to it first",
							sample[:i], retain, len(prose))
					}
				}
			}
		})
	}
}

// Test_builtin_findStandsFirst holds the scan to the front of the struct it is
// declared in.
//
// A built-in is reached through a method value — BenchmarkBuiltins takes
// p.pattern().Find and calls that — so this field is loaded once a call, in
// front of the scan itself. Moved off the front by two fields declared ahead of
// it, one scan came in a fifth slower over four of its cases and did so on a run
// of its own, where the same file grown by the same amount of code computing
// nothing moved it under a hundredth.
//
// What that establishes is the rule and not a reading of it: the offset is what
// was changed and what changed back, and why a load further into the struct
// costs what it does has not been measured. The rule is free to keep either
// way, and nothing else keeps it — a field declared ahead of this one builds,
// lints, and passes every other test here, and shows up only as time.
func Test_builtin_findStandsFirst(t *testing.T) {
	f, ok := reflect.TypeFor[builtin]().FieldByName("find")
	if !ok {
		t.Fatal("builtin declares no find field for a Masker to reach a scan through")
	}
	if f.Offset != 0 {
		t.Errorf("builtin.find stands at offset %d, want 0: a field declared ahead of the scan is one every call loads past", f.Offset)
	}
}
