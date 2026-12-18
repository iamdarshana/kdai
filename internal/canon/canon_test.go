package canon

import (
	"bytes"
	"testing"
)

func TestYAMLCanonicalizationIgnoresFormattingAndKeyOrder(t *testing.T) {
	first := []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sample\n  namespace: demo\ndata:\n  enabled: true\n")
	second := []byte("kind: ConfigMap\napiVersion: v1\ndata: {enabled: true}\nmetadata: {namespace: demo, name: sample}\n")
	a, err := YAMLToCanonical(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := YAMLToCanonical(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("equivalent YAML produced different signed bytes:\n%s\n%s", a, b)
	}
}

func TestYAMLCanonicalizationRejectsParserAmbiguity(t *testing.T) {
	for name, input := range map[string]string{
		"duplicate mapping key": "kind: ConfigMap\nkind: Secret\n",
		"alias":                 "base: &base {kind: ConfigMap}\ncopy: *base\n",
		"multiple documents":    "kind: ConfigMap\n---\nkind: Secret\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := YAMLToCanonical([]byte(input)); err == nil {
				t.Fatalf("ambiguous YAML accepted: %s", input)
			}
		})
	}
}

func TestJSONCanonicalizationSortsKeysAndRejectsTrailingValues(t *testing.T) {
	a, err := JSONCanonical([]byte(`{"z":1,"a":{"y":2,"x":3}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := JSONCanonical([]byte("{\"a\": {\"x\": 3, \"y\": 2}, \"z\": 1}"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("JSON key order changed canonical output: %s != %s", a, b)
	}
	if _, err := JSONCanonical([]byte(`{"kind":"ConfigMap"} {"kind":"Secret"}`)); err == nil {
		t.Fatal("multiple JSON values were accepted as one signed artifact")
	}
}
