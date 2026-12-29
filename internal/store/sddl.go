package store

import "strings"

const windowsLocalSystemSID = "S-1-5-18"

// formatOwnerDirSDDL builds a protected Windows SDDL string with (OI)(CI)
// inheritance flags for private directories owned by userSID/ownerSID.
// When TokenUser and TokenOwner differ (such as elevated tokens), both SIDs
// are granted Generic All and ownerSID is set as the SDDL owner. LocalSystem
// (SY) is appended only when neither SID is already S-1-5-18.
func formatOwnerDirSDDL(userSID, ownerSID string) string {
	return formatOwnerSDDL(userSID, ownerSID, "OICI")
}

// formatOwnerPipeSDDL builds a protected Windows SDDL string for private Named
// Pipes owned by userSID/ownerSID.
func formatOwnerPipeSDDL(userSID, ownerSID string) string {
	return formatOwnerSDDL(userSID, ownerSID, "")
}

func formatOwnerSDDL(userSID, ownerSID, aceFlags string) string {
	userSID = strings.TrimSpace(userSID)
	ownerSID = strings.TrimSpace(ownerSID)
	if ownerSID == "" {
		ownerSID = userSID
	}
	if userSID == "" {
		userSID = ownerSID
	}

	var b strings.Builder
	if ownerSID != "" {
		b.WriteString("O:")
		b.WriteString(ownerSID)
	}
	b.WriteString("D:P")

	var sids []string
	hasSystem := false
	addSID := func(sid string) {
		if sid == "" {
			return
		}
		if sid == windowsLocalSystemSID || sid == "SY" {
			if hasSystem {
				return
			}
			hasSystem = true
			sids = append(sids, sid)
			return
		}
		for _, existing := range sids {
			if existing == sid {
				return
			}
		}
		sids = append(sids, sid)
	}

	addSID(userSID)
	addSID(ownerSID)
	if !hasSystem {
		addSID("SY")
	}

	for _, sid := range sids {
		b.WriteString("(A;")
		b.WriteString(aceFlags)
		b.WriteString(";GA;;;")
		b.WriteString(sid)
		b.WriteByte(')')
	}
	return b.String()
}
