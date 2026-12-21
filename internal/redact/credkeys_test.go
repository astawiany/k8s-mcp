package redact

import (
	"reflect"
	"strings"
	"testing"
)

func TestKeyHoldsCredential(t *testing.T) {
	for k, want := range map[string]bool{
		"password": true, "DB_PASSWORD": true, "db.password": true, "apiKey": true, "api-key": true,
		"AWS_SECRET_ACCESS_KEY": true, "accessKey": true, "private_key": true, "authToken": true,
		"Authorization": true, "credentials": true, "passphrase": true,
		// references to a credential, not the credential
		"secretName": false, "existingSecret": true, "tokenFile": false, "passwordSecretRef": false,
		"keyPrefix": false, "key": false, "auth": false, "ca.crt": false, "LOG_LEVEL": false, "bypass": false,
	} {
		if got := KeyHoldsCredential(k); got != want {
			t.Errorf("KeyHoldsCredential(%q) = %v, want %v", k, got, want)
		}
	}
}

func TestMaskLines(t *testing.T) {
	for in, want := range map[string]string{
		"db.password=hunter2":                       "db.password=" + Redacted,
		"url: http://x\npassword: hunter2\nmode: a": "url: http://x\npassword: " + Redacted + "\nmode: a",
		`{"password":"hunter2","user":"u"}`:         `{"password":"` + Redacted + `","user":"u"}`,
		"Authorization: Basic dXNlcjpodW50ZXIy":     "Authorization: " + Redacted,
		"curl -H 'Authorization: Bearer abc.def'":   "curl -H 'Authorization: " + Redacted,
		"got Bearer abcdefghijklmnopqrstuvwx ok":    "got Bearer " + Redacted + " ok",
		// readable
		"authentication succeeded":   "authentication succeeded",
		"cache key=abc":              "cache key=abc",
		"secretName: db-tls":         "secretName: db-tls",
		"tokenFile=/var/run/token":   "tokenFile=/var/run/token",
		"the bearer token is stored": "the bearer token is stored",
	} {
		if got := MaskLines(in); got != want {
			t.Errorf("MaskLines(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestCredentialLine(t *testing.T) {
	for line, want := range map[string]bool{
		"password=hunter2":                  true,
		"login failed, token: s3cr3t":       true,
		"Authorization: Basic dXNlcjpwYXNz": true,
		"authentication succeeded":          false,
		"invalid password for user bob":     false,
		"cache key=abc":                     false,
	} {
		if got := CredentialLine(line); got != want {
			t.Errorf("CredentialLine(%q) = %v, want %v", line, got, want)
		}
	}
}

func TestWorkloadMasksConfigMapCredentials(t *testing.T) {
	src := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cfg"},
		"data":{"DB_PASSWORD":"CMLEAK1","LOG_LEVEL":"debug","secretName":"db-tls",
		"app.properties":"mode=fast\ndb.password=CMLEAK2\nhost=db\n"},
		"binaryData":{"api_token":"Q01MRUFLMw=="}}`
	in := obj(t, src)
	out := Workload(in)
	assertAbsent(t, out, "CMLEAK1", "CMLEAK2", "Q01MRUFLMw")
	for _, keep := range []string{`"debug"`, `"db-tls"`, "mode=fast", "host=db"} {
		if !strings.Contains(dump(t, out), keep) {
			t.Errorf("%s was lost: %s", keep, dump(t, out))
		}
	}
	if !reflect.DeepEqual(in, obj(t, src)) {
		t.Fatal("Workload mutated its input")
	}
}

func TestWorkloadMasksHelmValues(t *testing.T) {
	flux := `{"apiVersion":"helm.toolkit.fluxcd.io/v2","kind":"HelmRelease","metadata":{"name":"db"},
		"spec":{"values":{"postgresql":{"auth":{"password":"HVLEAK1","pin":4,"existingSecret":"HVLEAK5","secretName":"db-tls"}},
		"credentials":{"user":"HVLEAK2"},"replicas":3,"tls":{"enabled":true},
		"extra":"a: b\napi_key: HVLEAK3\n"}}}`
	argo := `{"apiVersion":"argoproj.io/v1alpha1","kind":"Application","metadata":{"name":"x"},
		"spec":{"source":{"helm":{"parameters":[{"name":"db.password","value":"HVLEAK4"},{"name":"image.tag","value":"v1"}],
		"values":"redis:\n  token: HVLEAK6\n  size: 2\n"}}}}`
	for name, src := range map[string]string{"flux": flux, "argo": argo} {
		t.Run(name, func(t *testing.T) {
			out := Workload(obj(t, src))
			assertAbsent(t, out, "HVLEAK1", "HVLEAK2", "HVLEAK3", "HVLEAK4", "HVLEAK6")
			d := dump(t, out)
			for _, keep := range []string{`"v1"`, "size: 2"} {
				if name == "argo" && !strings.Contains(d, keep) {
					t.Errorf("%s was lost: %s", keep, d)
				}
			}
			if name == "flux" {
				for _, keep := range []string{`"db-tls"`, `"replicas":3`, `"enabled":true`} {
					if !strings.Contains(d, keep) {
						t.Errorf("%s was lost: %s", keep, d)
					}
				}
			}
		})
	}
}

func TestWorkloadMasksCredentialAnnotations(t *testing.T) {
	out := Workload(obj(t, `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"w","annotations":{
		"example.com/api-token":"ANLEAK1","example.com/notes":"owner: team\npassword: ANLEAK2","example.com/team":"core"}},
		"spec":{"template":{"metadata":{"annotations":{"vault.example.com/token":"ANLEAK3"}},"spec":{"containers":[]}}}}`))
	assertAbsent(t, out, "ANLEAK1", "ANLEAK2", "ANLEAK3")
	if !strings.Contains(dump(t, out), `"core"`) || !strings.Contains(dump(t, out), "owner: team") {
		t.Errorf("harmless annotation text lost: %s", dump(t, out))
	}
}

// Object is the wrapper backstop applied to every result; it must not apply
// the key-name rules, which only Workload (get, list, describe) uses.
func TestObjectDoesNotApplyKeyNameRules(t *testing.T) {
	src := `{"kind":"ConfigMap","metadata":{"name":"c"},"data":{"password":"visible"}}`
	if !reflect.DeepEqual(Object(obj(t, src)), obj(t, src)) {
		t.Fatal("Object changed a ConfigMap")
	}
}
