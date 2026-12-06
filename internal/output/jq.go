package output

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strings"
	"time"

	"github.com/itchyny/gojq"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// jqTimeout bounds a single jq evaluation.
const jqTimeout = 10 * time.Second

// parseJSONDocs parses b as one JSON document or a sequence of documents
// (JSON Lines, concatenated JSON) and returns them in gojq-compatible form.
func parseJSONDocs(b []byte) ([]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var docs []any
	for {
		var v any
		err := dec.Decode(&v)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("stdout is not valid JSON: %w", err)
		}
		docs = append(docs, normalizeJSON(v))
	}
	if len(docs) == 0 {
		return nil, errors.New("stdout is empty, nothing to run jq on")
	}
	return docs, nil
}

// normalizeJSON converts json.Number values into the int/float64/*big.Int
// types gojq expects.
func normalizeJSON(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil && i >= math.MinInt && i <= math.MaxInt {
			return int(i)
		}
		if bi, ok := new(big.Int).SetString(x.String(), 10); ok {
			return bi
		}
		f, _ := x.Float64()
		return f
	case []any:
		for i := range x {
			x[i] = normalizeJSON(x[i])
		}
		return x
	case map[string]any:
		for k, e := range x {
			x[k] = normalizeJSON(e)
		}
		return x
	}
	return v
}

// RunJQ evaluates expr over every JSON document in data and returns all
// results. data may be a single document or JSON Lines.
func RunJQ(data []byte, expr string) ([]any, error) {
	q, err := gojq.Parse(expr)
	if err != nil {
		return nil, core.Errf(core.ErrBadRequest, "jq: %v", err)
	}
	code, err := gojq.Compile(q)
	if err != nil {
		return nil, core.Errf(core.ErrBadRequest, "jq: %v", err)
	}
	docs, err := parseJSONDocs(data)
	if err != nil {
		return nil, core.Errf(core.ErrBadRequest, "jq: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), jqTimeout)
	defer cancel()
	var out []any
	for _, d := range docs {
		it := code.RunWithContext(ctx, d)
		for {
			v, ok := it.Next()
			if !ok {
				break
			}
			if e, isErr := v.(error); isErr {
				var he *gojq.HaltError
				if errors.As(e, &he) && he.Value() == nil {
					break
				}
				return out, core.Errf(core.ErrBadRequest, "jq: %v", e)
			}
			out = append(out, v)
		}
	}
	return out, nil
}

// FormatJQ renders jq results one per line: strings raw (like jq -r), other
// values as compact JSON.
func FormatJQ(vals []any) (string, error) {
	var sb strings.Builder
	for i, v := range vals {
		if i > 0 {
			sb.WriteByte('\n')
		}
		if s, ok := v.(string); ok {
			sb.WriteString(s)
			continue
		}
		b, err := gojq.Marshal(v)
		if err != nil {
			return "", err
		}
		sb.Write(b)
	}
	return sb.String(), nil
}

// truthy follows jq semantics: everything except null and false.
func truthy(v any) bool {
	if v == nil {
		return false
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return true
}
