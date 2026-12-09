// SPDX-License-Identifier: BSD-3-Clause

package evidenceplan

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSchemaIsTheRepositorys(t *testing.T) {
	want, err := os.ReadFile("../../schemas/evidence-plan-ir-v0.json")
	require.NoError(t, err)
	require.Equal(t, string(want), string(schemaBytes), "go/evidenceplan/evidence-plan-ir-v0.json must be a byte copy of schemas/evidence-plan-ir-v0.json")
}
