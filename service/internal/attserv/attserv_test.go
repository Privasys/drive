package attserv

import (
	"testing"

	ratls "enclave-os-mini/clients/go/ratls"
)

func TestVerificationAlwaysAsksPrivasys(t *testing.T) {
	for _, named := range []string{"", "https://as.privasys.org", "https://AS.privasys.org:443/verify/", "https://as.privasys.org/verify"} {
		q := Verification(named, "tok")
		if len(q.Base) != 1 || q.Base[0].URL != ratls.PrivasysAttestationServer || q.Base[0].Token == nil {
			t.Fatalf("%q: the base is not Privasys's server with the token: %+v", named, q.Base)
		}
		if len(q.Extra) != 0 {
			t.Errorf("%q is Privasys's server, so nothing is added: %+v", named, q.Extra)
		}
	}
}

func TestVerificationAddsAnotherServerWithoutTheToken(t *testing.T) {
	q := Verification("https://as.example.com/verify", "tok")
	if len(q.Base) != 1 || q.Base[0].URL != ratls.PrivasysAttestationServer {
		t.Fatalf("Privasys's server must stay: %+v", q.Base)
	}
	if len(q.Extra) != 1 || q.Extra[0].URL != "https://as.example.com/verify" {
		t.Fatalf("the named server must be added: %+v", q.Extra)
	}
	if q.Extra[0].Token != nil {
		t.Error("the Privasys token must not go to another server")
	}
	if q := Verification("https://as.privasys.org:8443/verify", "tok"); len(q.Extra) != 1 {
		t.Error("another port is another server")
	}
}
