// SPDX-License-Identifier: Apache-2.0

package personalhistory_test

import (
	"encoding/json"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/personalhistory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The container tests here build their inputs inline. The Basic corpus and the tests that run the
// package over it moved to the company home (evidencebook personalhistorybasic/vectors_test.go,
// issue 1583); they run there against the pinned agent-action-capsule/go version.

func TestFileRoundTripsTheOctetsExactly(t *testing.T) {
	jsonMsg := evidencerequest.Message{Octets: []byte(`{"a":1}`), MediaType: evidencerequest.MediaTypeJSON}
	cborReply := []byte{0xa1, 0x61, 0x61, 0x01} // {"a": 1}, any octets: the file never re-encodes them
	f := personalhistory.File{Definition: map[string]any{"holder": "h"}, Exchanges: []personalhistory.FileExchange{
		{Request: jsonMsg, Reply: jsonMsg},
		{Request: evidencerequest.Message{Octets: []byte{0xa0}, MediaType: evidencerequest.MediaTypeCBOR}, Reply: evidencerequest.Message{Octets: cborReply, MediaType: evidencerequest.MediaTypeCBOR}},
	}}
	encoded, err := personalhistory.EncodeFile(f)
	require.NoError(t, err)
	back, err := personalhistory.ParseFile(encoded)
	require.NoError(t, err)
	require.Len(t, back.Exchanges, 2)
	assert.Equal(t, f.Exchanges[0].Request.Octets, back.Exchanges[0].Request.Octets)
	assert.Equal(t, jsonMsg.Octets, back.Exchanges[0].Reply.Octets)
	assert.Equal(t, cborReply, back.Exchanges[1].Reply.Octets)
	assert.Equal(t, evidencerequest.MediaTypeCBOR, back.Exchanges[1].Reply.MediaType)
	again, err := personalhistory.EncodeFile(back)
	require.NoError(t, err)
	assert.Equal(t, encoded, again, "JCS, so one History has one file")

	_, err = personalhistory.EncodeFile(personalhistory.File{Definition: map[string]any{}, Exchanges: []personalhistory.FileExchange{
		{Request: evidencerequest.Message{Octets: []byte{0xff, 0xfe}, MediaType: evidencerequest.MediaTypeJSON}, Reply: jsonMsg},
	}})
	assert.ErrorIs(t, err, personalhistory.ErrInvalid, "JSON octets a JSON string cannot carry exactly")
	escaped := evidencerequest.Message{Octets: []byte(`{"a":"\ud800"}`), MediaType: evidencerequest.MediaTypeJSON}
	encoded, err = personalhistory.EncodeFile(personalhistory.File{Definition: map[string]any{}, Exchanges: []personalhistory.FileExchange{{Request: escaped, Reply: escaped}}})
	require.NoError(t, err, "an escape is ASCII, carried as is")
	back, err = personalhistory.ParseFile(encoded)
	require.NoError(t, err)
	assert.Equal(t, escaped.Octets, back.Exchanges[0].Reply.Octets)
	_, err = personalhistory.EncodeFile(personalhistory.File{Definition: map[string]any{}, Exchanges: []personalhistory.FileExchange{
		{Request: evidencerequest.Message{Octets: []byte("{}"), MediaType: "text/plain"}, Reply: jsonMsg},
	}})
	assert.ErrorIs(t, err, personalhistory.ErrInvalid)
}

func TestParseFileRefusesWhatIsNotTheContainer(t *testing.T) {
	msg := `{"media_type":"application/json","octets_text":"{}"}`
	cases := map[string]string{
		"not JSON":              `not json`,
		"an array":              `[]`,
		"duplicate member":      `{"history":"personal_history_basic/1","history":"personal_history_basic/1","definition":{},"exchanges":[]}`,
		"another level":         `{"history":"personal_history_basic/2","definition":{},"exchanges":[]}`,
		"an extra member":       `{"history":"personal_history_basic/1","definition":{},"exchanges":[],"carrier":"x"}`,
		"no definition":         `{"history":"personal_history_basic/1","exchanges":[]}`,
		"exchanges not a list":  `{"history":"personal_history_basic/1","definition":{},"exchanges":{}}`,
		"exchange extra member": `{"history":"personal_history_basic/1","definition":{},"exchanges":[{"request":` + msg + `,"reply":` + msg + `,"x":1}]}`,
		"message extra member":  `{"history":"personal_history_basic/1","definition":{},"exchanges":[{"request":{"media_type":"application/json","octets_text":"{}","x":1},"reply":` + msg + `}]}`,
		"JSON given as hex":     `{"history":"personal_history_basic/1","definition":{},"exchanges":[{"request":{"media_type":"application/json","octets_hex":"7b7d"},"reply":` + msg + `}]}`,
		"CBOR given as text":    `{"history":"personal_history_basic/1","definition":{},"exchanges":[{"request":{"media_type":"application/cbor","octets_text":"{}"},"reply":` + msg + `}]}`,
		"uppercase hex":         `{"history":"personal_history_basic/1","definition":{},"exchanges":[{"request":{"media_type":"application/cbor","octets_hex":"A0"},"reply":` + msg + `}]}`,
		"odd-length hex":        `{"history":"personal_history_basic/1","definition":{},"exchanges":[{"request":{"media_type":"application/cbor","octets_hex":"a"},"reply":` + msg + `}]}`,
		"unknown media type":    `{"history":"personal_history_basic/1","definition":{},"exchanges":[{"request":{"media_type":"text/plain","octets_text":"{}"},"reply":` + msg + `}]}`,
	}
	for name, text := range cases {
		_, err := personalhistory.ParseFile([]byte(text))
		assert.ErrorIs(t, err, personalhistory.ErrInvalid, name)
	}
	_, err := personalhistory.ParseFile([]byte(`{"history":"personal_history_basic/1","definition":{},"exchanges":[{"request":` + msg + `,"reply":` + msg + `}]}`))
	assert.NoError(t, err, "the container itself")
}

// A History file carries tick_paths when present (PH §8.2) and round-trips it exactly.
func TestFileTickPathsRoundTrip(t *testing.T) {
	raw := []byte(`{"anchor_tick":"00","paths":[{"consistency":"00","evidence_stream":"s","tick":"00"}]}`)
	tp, err := personalhistory.ParseTickPaths(raw)
	require.NoError(t, err)
	msg := evidencerequest.Message{Octets: []byte(`{"a":1}`), MediaType: evidencerequest.MediaTypeJSON}
	f := personalhistory.File{Definition: map[string]any{"holder": "h"}, TickPaths: &tp,
		Exchanges: []personalhistory.FileExchange{{Request: msg, Reply: msg}}}
	encoded, err := personalhistory.EncodeFile(f)
	require.NoError(t, err)
	back, err := personalhistory.ParseFile(encoded)
	require.NoError(t, err)
	require.NotNil(t, back.TickPaths)
	assert.Equal(t, tp, *back.TickPaths)
	value, err := evidencerequest.DecodeJSON(raw)
	require.NoError(t, err)
	want, err := evidencerequest.EncodeJCS(value)
	require.NoError(t, err)
	var file map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(encoded, &file))
	assert.JSONEq(t, string(want), string(file["tick_paths"]))
}

// A tick_paths member not of the PH §8.3 form is refused, alone and inside a file.
func TestParseRefusesInvalidTickPaths(t *testing.T) {
	path := `{"consistency":"00","evidence_stream":"s","tick":"00"}`
	for name, text := range map[string]string{
		"not an object":       `[]`,
		"an extra member":     `{"anchor_tick":"00","paths":[` + path + `],"x":1}`,
		"no paths":            `{"anchor_tick":"00","paths":[]}`,
		"anchor not hex":      `{"anchor_tick":"zz","paths":[` + path + `]}`,
		"uppercase hex":       `{"anchor_tick":"AB","paths":[` + path + `]}`,
		"path extra member":   `{"anchor_tick":"00","paths":[{"consistency":"00","evidence_stream":"s","tick":"00","x":1}]}`,
		"empty stream":        `{"anchor_tick":"00","paths":[{"consistency":"00","evidence_stream":"","tick":"00"}]}`,
		"duplicate stream":    `{"anchor_tick":"00","paths":[` + path + `,` + path + `]}`,
		"unsorted streams":    `{"anchor_tick":"00","paths":[{"consistency":"00","evidence_stream":"t","tick":"00"},` + path + `]}`,
		"consistency missing": `{"anchor_tick":"00","paths":[{"evidence_stream":"s","tick":"00"}]}`,
	} {
		_, err := personalhistory.ParseTickPaths([]byte(text))
		assert.ErrorIs(t, err, personalhistory.ErrInvalid, name)
		_, err = personalhistory.ParseFile([]byte(`{"history":"personal_history_basic/1","definition":{},"exchanges":[],"tick_paths":` + text + `}`))
		assert.ErrorIs(t, err, personalhistory.ErrInvalid, name)
	}
}
