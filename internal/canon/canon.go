// Package canon produces the exact bytes that KDAI signs.
//
// Kubernetes manifests are YAML. Two files can differ in key order, quoting,
// and comments while describing the same object, so a signature over raw YAML
// would break for innocent edits and could also disagree between parsers.
// KDAI rejects YAML aliases (they are a classic source of parser disagreement)
// and signs one canonical JSON encoding: sorted object keys, no insignificant
// whitespace, and no HTML escaping. Verification recomputes that encoding and
// requires a byte-for-byte match, then checks the signature over those bytes.
package canon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// YAMLToCanonical parses a single YAML document and returns canonical JSON.
func YAMLToCanonical(in []byte) ([]byte, error) {
	dec := yaml.NewDecoder(bytes.NewReader(in))
	var node yaml.Node
	if err := dec.Decode(&node); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	var extra yaml.Node
	err := dec.Decode(&extra)
	if err == nil {
		return nil, errors.New("multiple YAML documents are not allowed in one manifest")
	}
	if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	v, err := fromNode(&node)
	if err != nil {
		return nil, err
	}
	return Marshal(v)
}

// Marshal encodes v as canonical JSON.
func Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("canonical json: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

// JSONCanonical re-encodes JSON so object keys are ordered and whitespace is fixed.
func JSONCanonical(in []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("parse json: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("multiple JSON values are not allowed")
	}
	return Marshal(normalize(v))
}

func normalize(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, child := range t {
			out[k] = normalize(child)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, child := range t {
			out[i] = normalize(child)
		}
		return out
	default:
		return v
	}
}

func fromNode(n *yaml.Node) (any, error) {
	if n == nil {
		return nil, errors.New("empty yaml node")
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil, errors.New("expected a single YAML document")
		}
		return fromNode(n.Content[0])
	case yaml.MappingNode:
		if len(n.Content)%2 != 0 {
			return nil, errors.New("invalid YAML mapping")
		}
		m := make(map[string]any, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode {
				return nil, errors.New("YAML mapping keys must be scalars")
			}
			if _, exists := m[k.Value]; exists {
				return nil, fmt.Errorf("duplicate YAML key %q", k.Value)
			}
			val, err := fromNode(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			m[k.Value] = val
		}
		return m, nil
	case yaml.SequenceNode:
		arr := make([]any, len(n.Content))
		for i, c := range n.Content {
			val, err := fromNode(c)
			if err != nil {
				return nil, err
			}
			arr[i] = val
		}
		return arr, nil
	case yaml.ScalarNode:
		return scalar(n)
	case yaml.AliasNode:
		return nil, errors.New("YAML aliases are rejected so two parsers cannot disagree on the signed bytes")
	default:
		return nil, fmt.Errorf("unsupported YAML node kind %d", n.Kind)
	}
}

func scalar(n *yaml.Node) (any, error) {
	switch n.Tag {
	case "!!str", "!!timestamp", "!":
		// Timestamps stay as the literal text. Reformatting them would change
		// the signed bytes between a signer and a verifier.
		return n.Value, nil
	case "!!int", "!!float":
		num := json.Number(n.Value)
		if _, err := num.Int64(); err != nil {
			if _, ferr := num.Float64(); ferr != nil {
				return nil, fmt.Errorf("numeric scalar %q is not valid JSON", n.Value)
			}
		}
		return num, nil
	case "!!bool":
		switch n.Value {
		case "true":
			return true, nil
		case "false":
			return false, nil
		default:
			return nil, fmt.Errorf("invalid boolean %q", n.Value)
		}
	case "!!null":
		return nil, nil
	default:
		if n.Tag == "" || n.Tag == "!!str" {
			return n.Value, nil
		}
		return nil, fmt.Errorf("unsupported YAML scalar tag %s", n.Tag)
	}
}
