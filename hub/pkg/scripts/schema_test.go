package scripts

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestAgentScriptSizeLimits(t *testing.T) {
	if err := ValidateJobSize(65535); err != nil {
		t.Fatal(err)
	}
	if err := ValidateJobSize(65536); err == nil {
		t.Fatal("a 64 KiB job leaves no room for the trailing NUL")
	}

	schema := &ParameterSchema{}
	values := map[string]string{}
	for i := range 64 {
		name := fmt.Sprintf("field%d", i)
		schema.Parameters = append(schema.Parameters, ParameterDef{Name: name, Type: "string"})
		values[name] = ""
	}
	if err := ValidateParameters(schema, values); err != nil {
		t.Fatal(err)
	}
	schema.Parameters = append(schema.Parameters, ParameterDef{Name: "extra", Type: "string"})
	values["extra"] = ""
	if err := ValidateParameters(schema, values); !errors.Is(err, ErrInvalidParameter) {
		t.Fatalf("65 parameters: %v", err)
	}
}

func TestAgentParameterSizeIncludesEscaping(t *testing.T) {
	schema := &ParameterSchema{Parameters: []ParameterDef{{Name: "a", Type: "string"}, {Name: "b", Type: "string"}}}
	// Go encodes each '&' as six bytes. Both decoded values fit comfortably
	// in the agent's individual environment variable slots.
	values := map[string]string{"a": strings.Repeat("&", 1500), "b": strings.Repeat("&", 1200)}
	raw, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	values["b"] += strings.Repeat("x", 16383-len(raw))
	if err := ValidateParameters(schema, values); err != nil {
		t.Fatal(err)
	}
	values["b"] += "x"
	if err := ValidateParameters(schema, values); !errors.Is(err, ErrInvalidParameter) {
		t.Fatalf("a 16 KiB parameter object leaves no room for the trailing NUL: %v", err)
	}
}
