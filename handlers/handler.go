package handlers

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"adel/config"
	"adel/middleware"
	"adel/models"
	"adel/session"
	"adel/version"

	"github.com/go-ldap/ldap/v3"
	"github.com/gorilla/mux"
)

const (
	errMsgSessionNotFound    = "Session not found"
	errMsgInvalidRequestBody = "Invalid request body"
	errMsgSearchNotPermitted = "Search is not permitted for this user"
	errMsgQueryRequired      = "A query or filter is required; listing all groups is not supported"
	logKeyUserDN             = "userDN"
	logKeyUsername           = "username"

	// objectClassGroup is the LDAP objectClass marking an entry as a group.
	objectClassGroup = "group"
	// logKeyGroup is the structured-logging key for a group name. Same spelling as
	// objectClassGroup, but an unrelated concept, so it is derived rather than retyped.
	logKeyGroup = objectClassGroup

	// minGroupQueryLen mirrors the UI's debounce threshold. Shorter queries match
	// most of the directory, which is the unbounded listing this endpoint refuses.
	minGroupQueryLen = 2

	// maxResolveDNs caps a single membership-resolution request. A user in more
	// groups than this is well outside normal, and the filter would get unwieldy.
	maxResolveDNs = 500

	// minPasswordLen mirrors the UI's complexity rules in web/src/lib/password.ts.
	// The directory's own policy remains the real authority; this is a floor enforced
	// server-side so a direct API call cannot bypass what the UI presents as required.
	minPasswordLen = 9

	// errMsgPasswordComplexity is returned when a password fails the floor above. It
	// deliberately restates the rules rather than reporting which one failed, matching
	// the requirement list the UI already shows.
	errMsgPasswordComplexity = "Password must be at least 9 characters and contain a number, " +
		"a capital letter, and a special character"
)

// specialPasswordChars is the punctuation set accepted as a "special character",
// kept in sync with the character class in web/src/lib/password.ts.
const specialPasswordChars = "!@#$%^&*()_+-=[]{};':\"\\|,.<>/?"

// groupAttributes are the attributes read for group listings and lookups.
// Deliberately excludes "member": on large groups that array holds every member DN
// and dominates the response size, and no consumer of these endpoints reads it.
var groupAttributes = []string{"dn", "cn", "sAMAccountName", "description", "groupType", "distinguishedName"} //nolint:goconst // LDAP schema attribute names, not app-level constants

// groupMemberAttributes are the attributes read for each member of a group. objectClass
// is included so member groups can be told apart from users and linked accordingly.
var groupMemberAttributes = []string{"dn", "cn", "sAMAccountName", "displayName", "mail", "objectClass"} //nolint:goconst // LDAP schema attribute names, not app-level constants

// Handler holds dependencies for HTTP handlers
type Handler struct {
	config     *config.Config
	sessionMgr *session.Manager
}

// NewHandler creates a new Handler instance
func NewHandler(cfg *config.Config, sessionMgr *session.Manager) *Handler {
	return &Handler{
		config:     cfg,
		sessionMgr: sessionMgr,
	}
}

// Health handles health check requests
func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	response := models.HealthResponse{
		Status:      "healthy",
		Version:     version.Version,
		Environment: h.config.Server.Environment,
		Timestamp:   time.Now(),
		ADServer:    h.config.AD.Server,
		ADPort:      h.config.AD.Port,
	}
	writeJSON(w, http.StatusOK, response)
}

// Login handles user login and creates a session
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req models.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.LoginResponse{
			Success: false,
			Message: errMsgInvalidRequestBody,
		})
		return
	}

	if req.Username == "" || req.Password == "" {
		writeJSON(w, http.StatusBadRequest, models.LoginResponse{
			Success: false,
			Message: "Username and password are required",
		})
		return
	}

	// Attempt login
	sess, err := h.sessionMgr.Login(req.Username, req.Password)
	if err != nil {
		slog.Warn("Login failed", "username", req.Username, "error", err)
		writeJSON(w, http.StatusUnauthorized, models.LoginResponse{
			Success: false,
			Message: "Authentication failed",
		})
		return
	}

	// Get user details after successful login
	user, err := h.getUserByDN(sess.Conn, sess.UserDN)
	if err != nil {
		slog.Error("Failed to get user details", "error", err)
	}

	writeJSON(w, http.StatusOK, models.LoginResponse{
		Success:   true,
		SessionID: sess.ID,
		Message:   "Login successful",
		User:      user,
	})
}

// Logout handles user logout
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	var req models.LogoutRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		// Try to get session ID from header
		req.SessionID = r.Header.Get("X-Session-ID")
	}

	if req.SessionID == "" {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "Session ID is required",
		})
		return
	}

	if err := h.sessionMgr.Logout(req.SessionID); err != nil {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, models.APIResponse{
		Success: true,
		Message: "Logged out successfully",
	})
}

// GetUser retrieves user attributes by username
func (h *Handler) GetUser(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.UserResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	vars := mux.Vars(r)
	username := vars["username"]
	if username == "" {
		writeJSON(w, http.StatusBadRequest, models.UserResponse{
			Success: false,
			Error:   "Username is required", //nolint:goconst // API error message is intentionally local to this response
		})
		return
	}

	// Reading another user's profile exposes directory contents, so it needs browse
	// access; your own profile is always readable.
	if !strings.EqualFold(username, sess.Username) &&
		h.config.AD.AccessFor(sess.MemberOf) == config.SearchDenied {
		writeJSON(w, http.StatusForbidden, models.UserResponse{
			Success: false,
			Error:   errMsgSearchNotPermitted,
		})
		return
	}

	// Search for the user
	user, err := h.findUser(sess.Conn, username)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.UserResponse{
			Success: false,
			Error:   fmt.Sprintf("User not found: %v", err),
		})
		return
	}

	// A scoped lead may only read their own subordinates. Without this the scoping on
	// /search would be cosmetic: a lead could read any user by naming them directly.
	// Reported as "not found" so the response does not confirm the user exists.
	if h.config.AD.AccessFor(sess.MemberOf) == config.SearchScoped &&
		!strings.EqualFold(username, sess.Username) &&
		!h.sharesLeadScope(sess, user.MemberOf) {
		slog.Warn("User lookup denied: target is outside the caller's lead scope",
			logKeyUsername, sess.Username, "target", username)
		writeJSON(w, http.StatusNotFound, models.UserResponse{
			Success: false,
			Error:   "User not found", //nolint:goconst // API error message is intentionally local to this response
		})
		return
	}

	writeJSON(w, http.StatusOK, models.UserResponse{
		Success: true,
		User:    user,
	})
}

// EditUser modifies user attributes
func (h *Handler) EditUser(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.APIResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	var req models.EditUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   errMsgInvalidRequestBody,
		})
		return
	}

	if req.Username == "" {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "Username is required",
		})
		return
	}

	if len(req.Attributes) == 0 {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "At least one attribute is required",
		})
		return
	}

	// Find user DN
	userDN, err := h.findUserDN(sess.Conn, req.Username)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.APIResponse{
			Success: false,
			Error:   fmt.Sprintf("User not found: %v", err),
		})
		return
	}

	// Build modify request
	modifyReq := ldap.NewModifyRequest(userDN, nil)
	for attr, value := range req.Attributes {
		if value == "" {
			modifyReq.Delete(attr, []string{})
		} else {
			modifyReq.Replace(attr, []string{value})
		}
	}

	// Execute modify
	if err := sess.Conn.Modify(modifyReq); err != nil {
		writeJSON(w, http.StatusInternalServerError, models.APIResponse{
			Success: false,
			Error:   fmt.Sprintf("Failed to modify user: %v", err),
		})
		return
	}

	writeJSON(w, http.StatusOK, models.APIResponse{
		Success: true,
		Message: "User updated successfully",
	})
}

// leadScopeGroups resolves the groups a scoped user is entitled to see: every group
// whose CN matches one of their lead wildcards. It is the bridge between the derived
// "engineering-*" identifiers and the concrete DNs that membership filters need.
//
// An empty result means the wildcards matched nothing, and callers must deny rather than
// fall through to an unscoped search.
func (h *Handler) leadScopeGroups(sess *session.Session) ([]*models.Group, error) {
	cnFilter := h.config.AD.LeadGroupCNFilter(sess.MemberOf)
	if cnFilter == "" {
		return nil, nil
	}

	searchReq := ldap.NewSearchRequest(
		h.config.AD.GetSearchBaseDN(),
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		h.config.AD.MaxSearchResults, 0, false,
		fmt.Sprintf("(&%s%s)", h.config.AD.GroupFilter, cnFilter),
		groupAttributes,
		nil,
	)

	sr, err := sess.Conn.Search(searchReq)
	if err != nil {
		return nil, err
	}

	return h.entriesToGroups(sr.Entries), nil
}

// leadScopeDNs returns the DNs of the groups a scoped user may see.
func (h *Handler) leadScopeDNs(sess *session.Session) ([]string, error) {
	groups, err := h.leadScopeGroups(sess)
	if err != nil {
		return nil, err
	}

	dns := make([]string, 0, len(groups))
	for _, g := range groups {
		dns = append(dns, g.DN)
	}
	return dns, nil
}

// sharesLeadScope reports whether any of the target's groups falls inside the caller's
// lead scope, i.e. whether the target is one of the caller's subordinates.
func (h *Handler) sharesLeadScope(sess *session.Session, targetMemberOf []string) bool {
	for _, dn := range targetMemberOf {
		cn, ok := config.GroupCN(dn)
		if !ok {
			continue
		}
		if h.config.AD.IsGroupInLeadScope(sess.MemberOf, cn) {
			return true
		}
	}
	return false
}

// filterToLeadScope keeps only the group DNs that fall inside the caller's lead scope,
// so a scoped lead never learns which out-of-scope groups a subordinate belongs to.
func (h *Handler) filterToLeadScope(sess *session.Session, memberOf []string) []string {
	kept := make([]string, 0, len(memberOf))
	for _, dn := range memberOf {
		cn, ok := config.GroupCN(dn)
		if !ok {
			continue
		}
		if h.config.AD.IsGroupInLeadScope(sess.MemberOf, cn) {
			kept = append(kept, dn)
		}
	}
	return kept
}

// denyOutOfScope writes the standard refusal for a scoped user whose request falls
// outside the groups they lead.
func denyOutOfScope(w http.ResponseWriter, sess *session.Session, operation string) {
	slog.Warn("Request denied: outside the caller's lead scope",
		"operation", operation,
		logKeyUsername, sess.Username,
		logKeyUserDN, sess.UserDN,
	)
	writeJSON(w, http.StatusForbidden, models.APIResponse{
		Success: false,
		Error:   errMsgSearchNotPermitted,
	})
}

// GetAllGroups retrieves all groups from AD
func (h *Handler) GetAllGroups(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.GroupsResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}
	access := h.config.AD.AccessFor(sess.MemberOf)
	if access == config.SearchDenied {
		slog.Warn("Group listing denied: user is not a member of any allowed group",
			"username", sess.Username,
			logKeyUserDN, sess.UserDN,
			"allowed_groups", h.config.AD.SearchAllowedGroups,
			"user_group_count", len(sess.MemberOf),
		)
		writeJSON(w, http.StatusForbidden, models.GroupsResponse{
			Success: false,
			Error:   errMsgSearchNotPermitted,
		})
		return
	}

	// A scoped lead may only see the groups within their wildcard, so their listing is
	// confined to those CNs rather than the whole base DN.
	scopeFilter := ""
	if access == config.SearchScoped {
		scopeFilter = h.config.AD.LeadGroupCNFilter(sess.MemberOf)
		if scopeFilter == "" {
			denyOutOfScope(w, sess, "GetAllGroups")
			return
		}
	}

	// Get optional baseDN from query params
	baseDN := r.URL.Query().Get("baseDN")
	if baseDN == "" {
		baseDN = h.config.AD.GetSearchBaseDN()
	}

	// A query (or an explicit filter) is mandatory: an unfiltered listing walks every
	// group under the base DN, which is prohibitively expensive on real directories.
	query := strings.TrimSpace(r.URL.Query().Get("query"))
	explicitFilter := r.URL.Query().Get("filter")
	if query == "" && explicitFilter == "" {
		writeJSON(w, http.StatusBadRequest, models.GroupsResponse{
			Success: false,
			Error:   errMsgQueryRequired,
		})
		return
	}
	if query != "" && len([]rune(query)) < minGroupQueryLen {
		writeJSON(w, http.StatusBadRequest, models.GroupsResponse{
			Success: false,
			Error:   fmt.Sprintf("Query must be at least %d characters", minGroupQueryLen),
		})
		return
	}

	// query builds a safe escaped filter; an explicit filter is used verbatim.
	filter := explicitFilter
	if query != "" {
		escaped := ldap.EscapeFilter(query)
		filter = fmt.Sprintf(
			"(&%s(|(cn=*%s*)(sAMAccountName=*%s*)))",
			h.config.AD.GroupFilter, escaped, escaped,
		)
	}

	// The scope is ANDed on last so it cannot be widened by the caller's own filter, and
	// the base DN is forced back to the configured root so a custom baseDN cannot reach
	// outside it either.
	if scopeFilter != "" {
		filter = fmt.Sprintf("(&%s%s)", filter, scopeFilter)
		baseDN = h.config.AD.GetSearchBaseDN()
	}

	// Search for groups
	searchReq := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		h.config.AD.MaxSearchResults, 0, false,
		filter,
		groupAttributes,
		nil,
	)

	sr, err := sess.Conn.Search(searchReq)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, models.GroupsResponse{
			Success: false,
			Error:   fmt.Sprintf("Failed to search groups: %v", err),
		})
		return
	}

	groups := h.entriesToGroups(sr.Entries)

	writeJSON(w, http.StatusOK, models.GroupsResponse{
		Success: true,
		Groups:  groups,
		Count:   len(groups),
	})
}

// GetGroup returns a single group by CN or sAMAccountName together with its members.
// Gated by the same allow-list as GetAllGroups: it exposes directory contents beyond the
// caller's own memberships, so it is a directory-browsing operation rather than a lookup
// bounded by who the caller is.
func (h *Handler) GetGroup(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.GroupDetailResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}
	access := h.config.AD.AccessFor(sess.MemberOf)
	if access == config.SearchDenied {
		slog.Warn("Group inspection denied: user is not a member of any allowed group",
			"username", sess.Username,
			logKeyUserDN, sess.UserDN,
			"allowed_groups", h.config.AD.SearchAllowedGroups,
			"user_group_count", len(sess.MemberOf),
		)
		writeJSON(w, http.StatusForbidden, models.GroupDetailResponse{
			Success: false,
			Error:   errMsgSearchNotPermitted,
		})
		return
	}

	groupName := strings.TrimSpace(mux.Vars(r)["groupName"])
	if groupName == "" {
		writeJSON(w, http.StatusBadRequest, models.GroupDetailResponse{
			Success: false,
			Error:   "Group name is required",
		})
		return
	}

	group, err := h.findGroup(sess.Conn, groupName)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.GroupDetailResponse{
			Success: false,
			Error:   fmt.Sprintf("Group not found: %v", err),
		})
		return
	}

	// A scoped lead may only inspect groups inside their wildcard. The check runs on the
	// resolved group so it cannot be sidestepped by naming the group differently (CN vs
	// sAMAccountName), and reports "not found" rather than "forbidden" so the response
	// does not confirm that an out-of-scope group exists.
	if access == config.SearchScoped && !h.config.AD.IsGroupInLeadScope(sess.MemberOf, group.CN) {
		slog.Warn("Group inspection denied: group is outside the caller's lead scope",
			logKeyUsername, sess.Username, logKeyGroup, group.CN)
		writeJSON(w, http.StatusNotFound, models.GroupDetailResponse{
			Success: false,
			Error:   "Group not found",
		})
		return
	}

	// Member lookup is supplementary: a group that exists but whose members cannot be
	// read should still render, so a failure here degrades to an empty member list.
	members, truncated, err := h.findGroupMembers(sess.Conn, group.DN)
	if err != nil {
		slog.Warn("Failed to list group members",
			"username", sess.Username, "group", group.CN, "error", err)
		members = []*models.GroupMember{}
	}

	writeJSON(w, http.StatusOK, models.GroupDetailResponse{
		Success:     true,
		Group:       group,
		Members:     members,
		MemberCount: len(members),
		Truncated:   truncated,
	})
}

// findGroup looks up one group by CN or sAMAccountName.
func (h *Handler) findGroup(conn *ldap.Conn, groupName string) (*models.Group, error) {
	escaped := ldap.EscapeFilter(groupName)
	searchReq := ldap.NewSearchRequest(
		h.config.AD.GetSearchBaseDN(),
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		1, 0, false,
		fmt.Sprintf("(&%s(|(cn=%s)(sAMAccountName=%s)))", h.config.AD.GroupFilter, escaped, escaped),
		groupAttributes,
		nil,
	)

	sr, err := conn.Search(searchReq)
	if err != nil {
		return nil, err
	}
	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("group not found")
	}

	// entriesToGroups applies the exclusion lists, so an excluded group comes back empty
	// and is reported as missing rather than being revealed as "forbidden".
	groups := h.entriesToGroups(sr.Entries)
	if len(groups) == 0 {
		return nil, fmt.Errorf("group not found")
	}
	return groups[0], nil
}

// findGroupMembers lists the direct members of a group. It searches for entries whose
// memberOf points at the group rather than reading the group's own "member" attribute,
// so the directory applies the size limit and returns each member's attributes in the
// same round trip. Nested members are not expanded: a member group is returned as one
// entry, which the UI links to that group's own page.
//
// The bool reports whether the directory capped the result at MaxSearchResults.
func (h *Handler) findGroupMembers(conn *ldap.Conn, groupDN string) ([]*models.GroupMember, bool, error) {
	limit := h.config.AD.MaxSearchResults
	searchReq := ldap.NewSearchRequest(
		h.config.AD.GetSearchBaseDN(),
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		limit, 0, false,
		fmt.Sprintf("(memberOf=%s)", ldap.EscapeFilter(groupDN)),
		groupMemberAttributes,
		nil,
	)

	sr, err := conn.Search(searchReq)
	if err != nil {
		// A size-limit-exceeded result still carries the entries gathered so far, so it
		// is reported as a truncated success rather than an outright failure.
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) && sr != nil {
			return h.entriesToGroupMembers(sr.Entries), true, nil
		}
		return nil, false, err
	}

	members := h.entriesToGroupMembers(sr.Entries)
	return members, limit > 0 && len(sr.Entries) >= limit, nil
}

// entriesToGroupMembers maps member entries to models, dropping excluded containers.
func (h *Handler) entriesToGroupMembers(entries []*ldap.Entry) []*models.GroupMember {
	members := make([]*models.GroupMember, 0, len(entries))
	for _, entry := range entries {
		if h.isExcludedDN(entry.DN) {
			continue
		}

		isGroup := false
		for _, class := range entry.GetAttributeValues("objectClass") {
			if strings.EqualFold(class, objectClassGroup) {
				isGroup = true
				break
			}
		}

		cn := entry.GetAttributeValue("cn")
		if isGroup && h.isExcludedGroup(cn, entry.DN) {
			continue
		}

		members = append(members, &models.GroupMember{
			DN:             entry.DN,
			CN:             cn,
			SAMAccountName: entry.GetAttributeValue("sAMAccountName"),
			DisplayName:    entry.GetAttributeValue("displayName"),
			Email:          entry.GetAttributeValue("mail"),
			IsGroup:        isGroup,
		})
	}

	sort.Slice(members, func(i, j int) bool {
		return strings.ToLower(memberLabel(members[i])) < strings.ToLower(memberLabel(members[j]))
	})
	return members
}

// memberLabel is the name a member is sorted and displayed by.
func memberLabel(m *models.GroupMember) string {
	if m.DisplayName != "" {
		return m.DisplayName
	}
	if m.CN != "" {
		return m.CN
	}
	return m.DN
}

// entriesToGroups maps LDAP entries to group models, dropping excluded containers and
// groups. Members and MemberOf are intentionally left unset: groupAttributes does not
// request them, since they are unused here and costly on large groups.
func (h *Handler) entriesToGroups(entries []*ldap.Entry) []*models.Group {
	groups := make([]*models.Group, 0, len(entries))
	for _, entry := range entries {
		cn := entry.GetAttributeValue("cn")
		if h.isExcludedDN(entry.DN) || h.isExcludedGroup(cn, entry.DN) {
			continue
		}
		groups = append(groups, &models.Group{
			DN:                entry.DN,
			CN:                cn,
			SAMAccountName:    entry.GetAttributeValue("sAMAccountName"),
			Description:       entry.GetAttributeValue("description"),
			GroupType:         entry.GetAttributeValue("groupType"),
			DistinguishedName: entry.GetAttributeValue("distinguishedName"),
		})
	}
	return groups
}

// ResolveGroups looks up a specific set of group DNs in one search. It exists so the UI
// can decorate a user's own memberships with names and descriptions without listing the
// whole directory. The request is bounded by the caller's group count, so unlike
// GetAllGroups it is not gated by the search allow-list.
func (h *Handler) ResolveGroups(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.GroupsResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	var req models.ResolveGroupsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.GroupsResponse{
			Success: false,
			Error:   errMsgInvalidRequestBody,
		})
		return
	}

	// Keep only well-formed, non-duplicate DNs. Malformed input is skipped rather than
	// rejected outright so one bad memberOf value cannot break the whole page.
	seen := make(map[string]struct{}, len(req.DNs))
	dns := normalizeDNs(req.DNs, seen, maxResolveDNs)
	if len(dns) < countNonEmpty(req.DNs) {
		slog.Debug("Some DNs were skipped or truncated in group resolve request",
			"username", sess.Username, "requested", len(req.DNs), "accepted", len(dns))
	}

	if len(dns) == 0 {
		writeJSON(w, http.StatusOK, models.GroupsResponse{
			Success: true,
			Groups:  []*models.Group{},
			Count:   0,
		})
		return
	}

	groups, err := h.resolveGroupDNs(sess.Conn, dns, groupAttributes)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, models.GroupsResponse{
			Success: false,
			Error:   fmt.Sprintf("Failed to resolve groups: %v", err),
		})
		return
	}

	if req.Nested {
		groups = h.appendNestedGroups(sess, groups, dns, seen)
	}

	writeJSON(w, http.StatusOK, models.GroupsResponse{
		Success: true,
		Groups:  groups,
		Count:   len(groups),
	})
}

// appendNestedGroups adds the parent groups reached from the directly requested group
// DNs. The directory computes the transitive closure in a single search via
// matching-rule-in-chain, so the result belongs to the user whose direct memberships
// were supplied rather than implicitly belonging to the authenticated session user.
//
// Failures are not fatal — nested groups are supplementary, so a directory that does not
// support the matching rule degrades to the direct list rather than failing the request.
func (h *Handler) appendNestedGroups(sess *session.Session, direct []*models.Group, directDNs []string, seen map[string]struct{}) []*models.Group {
	searchReq := h.nestedGroupSearchRequest(directDNs)

	sr, err := sess.Conn.Search(searchReq)
	if err != nil {
		slog.Warn("Nested group search failed, returning direct memberships only",
			"username", sess.Username, "error", err)
		return direct
	}

	all := direct
	for _, g := range h.entriesToGroups(sr.Entries) {
		// seen holds the directly requested DNs, so whatever remains is inherited.
		if _, isDirect := seen[strings.ToLower(g.DN)]; isDirect {
			continue
		}
		g.Nested = true
		all = append(all, g)
	}
	return all
}

// nestedGroupSearchRequest builds the target-aware LDAP request separately so its
// filter can be regression-tested without requiring a live directory connection.
func (h *Handler) nestedGroupSearchRequest(directDNs []string) *ldap.SearchRequest {
	searchReq := ldap.NewSearchRequest(
		h.config.AD.GetSearchBaseDN(),
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		h.config.AD.MaxSearchResults, 0, false,
		session.NestedGroupFilterForMembers(h.config.AD.GroupFilter, directDNs),
		groupAttributes,
		nil,
	)
	return searchReq
}

// resolveGroupDNs looks up the given DNs in a single search and maps them to group
// models. Callers must pass DNs already validated by normalizeDNs.
func (h *Handler) resolveGroupDNs(conn *ldap.Conn, dns []string, attrs []string) ([]*models.Group, error) {
	clauses := make([]string, 0, len(dns))
	for _, dn := range dns {
		clauses = append(clauses, fmt.Sprintf("(distinguishedName=%s)", ldap.EscapeFilter(dn)))
	}

	filter := fmt.Sprintf("(&%s(|%s))", h.config.AD.GroupFilter, strings.Join(clauses, ""))
	searchReq := ldap.NewSearchRequest(
		h.config.AD.GetSearchBaseDN(),
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		len(clauses), 0, false,
		filter,
		attrs,
		nil,
	)

	sr, err := conn.Search(searchReq)
	if err != nil {
		return nil, err
	}

	return h.entriesToGroups(sr.Entries), nil
}

// normalizeDNs trims, validates and de-duplicates DNs against seen, recording each
// accepted DN there. Malformed entries are skipped rather than failing the request,
// so one bad memberOf value cannot break a whole lookup. At most limit are returned.
func normalizeDNs(dns []string, seen map[string]struct{}, limit int) []string {
	out := make([]string, 0, len(dns))
	for _, dn := range dns {
		dn = strings.TrimSpace(dn)
		if dn == "" {
			continue
		}
		key := strings.ToLower(dn)
		if _, dup := seen[key]; dup {
			continue
		}
		if _, err := ldap.ParseDN(dn); err != nil {
			slog.Debug("Skipping malformed DN in group resolve request", "dn", dn, "error", err)
			continue
		}
		seen[key] = struct{}{}
		out = append(out, dn)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// countNonEmpty reports how many entries are not blank, for logging how much of a
// request survived normalization.
func countNonEmpty(values []string) int {
	n := 0
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			n++
		}
	}
	return n
}

// GroupMembership returns every group the given user belongs to, together with the
// wildcard identifiers of the groups in which they hold a lead or PM role. Defaults to
// the calling user when no username is supplied.
//
// Group details are best-effort: a directory lookup that fails leaves the details empty
// but still returns the roles derived from the membership DNs, since role derivation
// reads only the DNs and does not depend on the lookup succeeding.
func (h *Handler) GroupMembership(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.GroupMembershipResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	// Looking up a user other than yourself exposes directory contents, so it is gated
	// like the other browsing endpoints; your own memberships always remain readable.
	username := strings.TrimSpace(mux.Vars(r)["username"])
	memberOf := sess.MemberOf
	isSelf := username == "" || strings.EqualFold(username, sess.Username)

	access := h.config.AD.AccessFor(sess.MemberOf)
	if !isSelf {
		if access == config.SearchDenied {
			writeJSON(w, http.StatusForbidden, models.GroupMembershipResponse{
				Success: false,
				Error:   errMsgSearchNotPermitted,
			})
			return
		}

		user, err := h.findUser(sess.Conn, username)
		if err != nil {
			logLDAPError("group membership lookup", err, map[string]string{logKeyUsername: username})
			writeJSON(w, http.StatusNotFound, models.GroupMembershipResponse{
				Success: false,
				Error:   fmt.Sprintf("Failed to get user: %v", err),
			})
			return
		}

		// A scoped lead may only inspect their own subordinates: the target must share at
		// least one in-scope group. Reported as "not found" so the response does not
		// confirm that an out-of-scope user exists.
		if access == config.SearchScoped && !h.sharesLeadScope(sess, user.MemberOf) {
			slog.Warn("Group membership lookup denied: user is outside the caller's lead scope",
				logKeyUsername, sess.Username, "target", username)
			writeJSON(w, http.StatusNotFound, models.GroupMembershipResponse{
				Success: false,
				Error:   "User not found",
			})
			return
		}

		memberOf = user.MemberOf
	}

	// The roles reported are always the target's own, but a scoped lead sees only the
	// portion of another user's memberships that falls inside their scope.
	leadGroups := h.config.AD.LeadGroupsFor(memberOf)
	if !isSelf && access == config.SearchScoped {
		memberOf = h.filterToLeadScope(sess, memberOf)
	}

	groups := []*models.Group{}
	if dns := normalizeDNs(memberOf, make(map[string]struct{}, len(memberOf)), maxResolveDNs); len(dns) > 0 {
		resolved, err := h.resolveGroupDNs(sess.Conn, dns, groupAttributes)
		if err != nil {
			// Degrade rather than fail: the roles above are still valid without details.
			slog.Warn("Failed to resolve group details, returning roles only",
				"username", sess.Username, "error", err)
		} else {
			groups = resolved
		}
	}

	writeJSON(w, http.StatusOK, models.GroupMembershipResponse{
		Success:             true,
		GroupDetails:        groups,
		LeadGroupMembership: leadGroups,
	})
}

// Team lists the groups the caller leads together with their members, so a lead can see
// everyone reporting into their teams in one view.
//
// The scope is the caller's own lead wildcards, so this is safe for any authenticated
// user: a non-lead simply has an empty scope and gets an empty team. Users with
// unrestricted access are not leads by definition and also get an empty result, which
// keeps the endpoint about leadership rather than doubling as a directory dump.
func (h *Handler) Team(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.TeamResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	leadGroups := h.config.AD.LeadGroupsFor(sess.MemberOf)
	if len(leadGroups) == 0 {
		writeJSON(w, http.StatusOK, models.TeamResponse{
			Success:             true,
			Groups:              []*models.TeamGroup{},
			LeadGroupMembership: []string{},
		})
		return
	}

	scopeGroups, err := h.leadScopeGroups(sess)
	if err != nil {
		slog.Error("Failed to resolve team scope",
			logKeyUsername, sess.Username, "error", err)
		writeJSON(w, http.StatusInternalServerError, models.TeamResponse{
			Success: false,
			Error:   "Failed to resolve team",
		})
		return
	}

	// Distinct members across all of the lead's groups, so someone in two teams is
	// counted once even though they appear under each group they belong to.
	distinct := make(map[string]struct{})
	teams := make([]*models.TeamGroup, 0, len(scopeGroups))

	for _, group := range scopeGroups {
		if h.isExcludedGroup(group.CN, group.DN) {
			continue
		}

		members, truncated, err := h.findGroupMembers(sess.Conn, group.DN)
		if err != nil {
			// One unreadable group must not blank the whole view, so it is listed with
			// no members rather than dropped.
			slog.Warn("Failed to list team group members",
				logKeyUsername, sess.Username, logKeyGroup, group.CN, "error", err)
			members = []*models.GroupMember{}
		}

		// Nested groups are structure, not people; the Team view lists users.
		users := make([]*models.GroupMember, 0, len(members))
		for _, m := range members {
			if m.IsGroup {
				continue
			}
			users = append(users, m)
			distinct[strings.ToLower(m.DN)] = struct{}{}
		}

		sort.Slice(users, func(i, j int) bool {
			return strings.ToLower(memberLabel(users[i])) < strings.ToLower(memberLabel(users[j]))
		})

		teams = append(teams, &models.TeamGroup{
			Group:     group,
			Members:   users,
			Truncated: truncated,
		})
	}

	sort.Slice(teams, func(i, j int) bool {
		return strings.ToLower(teams[i].Group.CN) < strings.ToLower(teams[j].Group.CN)
	})

	writeJSON(w, http.StatusOK, models.TeamResponse{
		Success:             true,
		Groups:              teams,
		MemberCount:         len(distinct),
		LeadGroupMembership: leadGroups,
	})
}

// AddUserToGroup adds a user to a group
func (h *Handler) AddUserToGroup(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.APIResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	var req models.GroupMembershipRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   errMsgInvalidRequestBody,
		})
		return
	}

	if req.Username == "" || req.GroupName == "" {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "Username and groupName are required",
		})
		return
	}

	userDN, err := h.findUserDN(sess.Conn, req.Username)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.APIResponse{
			Success: false,
			Error:   fmt.Sprintf("User not found: %v", err),
		})
		return
	}

	groupDN, err := h.findGroupDN(sess.Conn, req.GroupName)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.APIResponse{
			Success: false,
			Error:   fmt.Sprintf("Group not found: %v", err),
		})
		return
	}

	h.changeGroupMembership(w, sess, membershipAdd, membershipMember{name: req.Username, dn: userDN}, req.GroupName, groupDN)
}

// RemoveUserFromGroup removes a user from a group
func (h *Handler) RemoveUserFromGroup(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.APIResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	var req models.GroupMembershipRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   errMsgInvalidRequestBody,
		})
		return
	}

	if req.Username == "" || req.GroupName == "" {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "Username and groupName are required",
		})
		return
	}

	userDN, err := h.findUserDN(sess.Conn, req.Username)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.APIResponse{
			Success: false,
			Error:   fmt.Sprintf("User not found: %v", err),
		})
		return
	}

	groupDN, err := h.findGroupDN(sess.Conn, req.GroupName)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.APIResponse{
			Success: false,
			Error:   fmt.Sprintf("Group not found: %v", err),
		})
		return
	}

	h.changeGroupMembership(w, sess, membershipRemove, membershipMember{name: req.Username, dn: userDN}, req.GroupName, groupDN)
}

// membershipOp is the direction of a group membership change.
type membershipOp int

const (
	membershipAdd membershipOp = iota
	membershipRemove
)

// membershipMember is the entry added to or removed from a group's "member" attribute:
// either a user or a nested group.
type membershipMember struct {
	isGroup bool
	name    string
	dn      string
}

// label is the capitalised noun used in responses ("User" or "Group").
func (m membershipMember) label() string {
	if m.isGroup {
		return "Group"
	}
	return "User"
}

// logAttrs are the structured-log fields identifying the member. Users keep the
// "username"/"user_dn" keys the membership endpoints have always logged; a nested group
// is logged under its own keys so it is never mistaken for a user.
func (m membershipMember) logAttrs() []any {
	if m.isGroup {
		return []any{"member_group", m.name, "member_group_dn", m.dn}
	}
	return []any{logKeyUsername, m.name, "user_dn", m.dn}
}

// changeGroupMembership applies one add or remove of a member to a group and writes the
// response. The caller has already resolved both DNs, so each entry point decides for
// itself how the group is looked up and who may reach this point.
func (h *Handler) changeGroupMembership(
	w http.ResponseWriter,
	sess *session.Session,
	op membershipOp,
	member membershipMember,
	groupName, groupDN string,
) {
	subject := strings.ToLower(member.label())
	modifyReq := ldap.NewModifyRequest(groupDN, nil)
	operation, attempting, failed, succeeded := "AddMemberToGroup",
		"Attempting to add "+subject+" to group",
		"Failed to add "+subject+" to group",
		"Successfully added "+subject+" to group"
	if op == membershipAdd {
		modifyReq.Add("member", []string{member.dn})
	} else {
		modifyReq.Delete("member", []string{member.dn})
		operation, attempting, failed, succeeded = "RemoveMemberFromGroup",
			"Attempting to remove "+subject+" from group",
			"Failed to remove "+subject+" from group",
			"Successfully removed "+subject+" from group"
	}

	attemptAttrs := append([]any{"actor", sess.Username}, member.logAttrs()...)
	attemptAttrs = append(attemptAttrs, logKeyGroup, groupName, "group_dn", groupDN)
	slog.Info(attempting, attemptAttrs...) //nolint:gosec // G706: structured logging with key-value pairs, not string interpolation

	if err := sess.Conn.Modify(modifyReq); err != nil {
		errFields := map[string]string{
			"member":    member.name,
			"memberDN":  member.dn,
			"type":      subject,
			logKeyGroup: groupName,
			"groupDN":   groupDN,
		}
		logLDAPError(operation, err, errFields)

		// Adding an existing member, or removing a non-member, is a state conflict.
		if op == membershipAdd &&
			(strings.Contains(err.Error(), "Entry Already Exists") ||
				strings.Contains(err.Error(), "LDAP Result Code 68")) {
			writeJSON(w, http.StatusConflict, models.APIResponse{
				Success: false,
				Error:   member.label() + " is already a member of this group",
			})
			return
		}
		if op == membershipRemove &&
			(strings.Contains(err.Error(), "No Such Attribute") ||
				strings.Contains(err.Error(), "LDAP Result Code 16")) {
			writeJSON(w, http.StatusNotFound, models.APIResponse{
				Success: false,
				Error:   member.label() + " is not a member of this group",
			})
			return
		}

		if strings.Contains(err.Error(), "Insufficient Access") ||
			strings.Contains(err.Error(), "LDAP Result Code 50") {
			writeJSON(w, http.StatusForbidden, models.APIResponse{
				Success: false,
				Error:   "Permission denied: You don't have rights to modify this group",
			})
			return
		}

		writeJSON(w, http.StatusInternalServerError, models.APIResponse{
			Success: false,
			Error:   fmt.Sprintf("%s: %v", failed, err),
		})
		return
	}

	successAttrs := append([]any{"actor", sess.Username}, member.logAttrs()...)
	successAttrs = append(successAttrs, logKeyGroup, groupName)
	slog.Info(succeeded, successAttrs...) //nolint:gosec // G706: structured logging with key-value pairs, not string interpolation

	message := fmt.Sprintf("%s %s added to group %s successfully", member.label(), member.name, groupName)
	if op == membershipRemove {
		message = fmt.Sprintf("%s %s removed from group %s successfully", member.label(), member.name, groupName)
	}
	writeJSON(w, http.StatusOK, models.APIResponse{
		Success: true,
		Message: message,
	})
}

// authorizeGroupManagement checks, before any directory access, that the caller may
// manage group members. It writes the refusal itself and reports false when the request
// must stop.
//
// Only membership of AD_GROUP_MANAGEMENT_ALLOWED_GROUPS grants the capability. Lead and
// PM roles never do: a lead's access stays view-only, so no lead scoping is consulted
// here. The caller must also be allowed to browse groups, so management is not a way
// around the search restrictions.
func (h *Handler) authorizeGroupManagement(w http.ResponseWriter, sess *session.Session) bool {
	if !h.config.AD.CanManageGroupMembersFor(sess.MemberOf) {
		slog.Warn("Group member management denied: user is not a member of any allowed group",
			logKeyUsername, sess.Username,
			logKeyUserDN, sess.UserDN,
			"user_group_count", len(sess.MemberOf),
		)
		writeJSON(w, http.StatusForbidden, models.APIResponse{
			Success: false,
			Error:   "Group member management is not permitted for this user",
		})
		return false
	}

	if h.config.AD.AccessFor(sess.MemberOf) == config.SearchDenied {
		writeJSON(w, http.StatusForbidden, models.APIResponse{
			Success: false,
			Error:   errMsgSearchNotPermitted,
		})
		return false
	}
	return true
}

// resolveManageableGroup finds the group named in the URL. It writes the refusal itself
// and returns nil when the request must stop.
func (h *Handler) resolveManageableGroup(w http.ResponseWriter, r *http.Request, sess *session.Session) *models.Group {
	groupName := strings.TrimSpace(mux.Vars(r)["groupName"])
	if groupName == "" {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "Group name is required",
		})
		return nil
	}

	group, err := h.findGroup(sess.Conn, groupName)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.APIResponse{
			Success: false,
			Error:   "Group not found",
		})
		return nil
	}

	return group
}

// AddGroupMember adds a user, or a nested group, to the group named in the URL. It backs
// the Groups tab and is gated by AD_GROUP_MANAGEMENT_ALLOWED_GROUPS. The target group
// comes only from the URL, so the body cannot name a different group than the one that
// was authorized. The body carries exactly one of "username" and "memberGroup".
func (h *Handler) AddGroupMember(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.APIResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	if !h.authorizeGroupManagement(w, sess) {
		return
	}

	var req models.AddGroupMemberRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   errMsgInvalidRequestBody,
		})
		return
	}
	username := strings.TrimSpace(req.Username)
	memberGroup := strings.TrimSpace(req.MemberGroup)
	if (username == "") == (memberGroup == "") {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "Provide either username or memberGroup",
		})
		return
	}

	group := h.resolveManageableGroup(w, r, sess)
	if group == nil {
		return
	}

	if memberGroup != "" {
		h.addNestedGroup(w, sess, group, memberGroup)
		return
	}

	userDN, err := h.findUserDN(sess.Conn, username)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.APIResponse{
			Success: false,
			Error:   "User not found",
		})
		return
	}

	h.changeGroupMembership(w, sess, membershipAdd, membershipMember{name: username, dn: userDN}, group.CN, group.DN)
}

// addNestedGroup makes the named group a member of parent. The child is resolved with
// findGroup, so excluded groups report "not found" just as they do everywhere else.
//
// A group cannot contain itself. Longer cycles are not detected here: Active Directory
// tolerates them, and the nested lookups in this app are bounded, so they cost nothing
// worse than a confusing membership view.
func (h *Handler) addNestedGroup(w http.ResponseWriter, sess *session.Session, parent *models.Group, childName string) {
	child, err := h.findGroup(sess.Conn, childName)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.APIResponse{
			Success: false,
			Error:   "Member group not found",
		})
		return
	}

	if strings.EqualFold(child.DN, parent.DN) {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "A group cannot be added to itself",
		})
		return
	}

	h.changeGroupMembership(w, sess, membershipAdd, membershipMember{isGroup: true, name: child.CN, dn: child.DN}, parent.CN, parent.DN)
}

// RemoveMemberGroup removes a nested group from the group named in the URL. It is the
// counterpart of the "memberGroup" form of AddGroupMember and carries the same gate. The
// nested group is addressed by its own path segment, so a group and a user that happen to
// share a name are never confused.
func (h *Handler) RemoveMemberGroup(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.APIResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	if !h.authorizeGroupManagement(w, sess) {
		return
	}

	memberGroup := strings.TrimSpace(mux.Vars(r)["memberGroup"])
	if memberGroup == "" {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "Member group is required",
		})
		return
	}

	parent := h.resolveManageableGroup(w, r, sess)
	if parent == nil {
		return
	}

	child, err := h.findGroup(sess.Conn, memberGroup)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.APIResponse{
			Success: false,
			Error:   "Member group not found",
		})
		return
	}

	h.changeGroupMembership(w, sess, membershipRemove, membershipMember{isGroup: true, name: child.CN, dn: child.DN}, parent.CN, parent.DN)
}

// RemoveGroupMember removes a user from the group named in the URL. It is the
// counterpart of AddGroupMember and carries the same gate.
func (h *Handler) RemoveGroupMember(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.APIResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	if !h.authorizeGroupManagement(w, sess) {
		return
	}

	username := strings.TrimSpace(mux.Vars(r)["username"])
	if username == "" {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "Username is required",
		})
		return
	}

	group := h.resolveManageableGroup(w, r, sess)
	if group == nil {
		return
	}

	userDN, err := h.findUserDN(sess.Conn, username)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.APIResponse{
			Success: false,
			Error:   "User not found",
		})
		return
	}

	h.changeGroupMembership(w, sess, membershipRemove, membershipMember{name: username, dn: userDN}, group.CN, group.DN)
}

// GetCurrentUser returns information about the currently logged in user
func (h *Handler) GetCurrentUser(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.UserResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	user, err := h.getUserByDN(sess.Conn, sess.UserDN)
	if err != nil {
		if h.endSessionIfConnectionLost(sess, err) {
			writeJSON(w, http.StatusUnauthorized, models.UserResponse{
				Success: false,
				Error:   "Session expired, please sign in again",
			})
			return
		}
		slog.Error("Failed to get current user",
			logKeyUsername, sess.Username,
			logKeyUserDN, sess.UserDN,
			"error", err,
		)
		writeJSON(w, http.StatusInternalServerError, models.UserResponse{
			Success: false,
			Error:   fmt.Sprintf("Failed to get user: %v", err),
		})
		return
	}

	writeJSON(w, http.StatusOK, models.UserResponse{
		Success: true,
		User:    user,
	})
}

// endSessionIfConnectionLost ends sess and reports true when err shows its LDAP
// connection is gone. Such a session can never succeed again, so the caller should
// answer 401 and let the user sign in, not report a server error.
func (h *Handler) endSessionIfConnectionLost(sess *session.Session, err error) bool {
	connClosed := sess.Conn != nil && sess.Conn.IsClosing()
	if !connClosed && !ldap.IsErrorWithCode(err, ldap.ErrorNetwork) {
		return false
	}
	slog.Info("LDAP connection lost during request, ending session",
		logKeyUsername, sess.Username,
		"error", err,
	)
	if h.sessionMgr != nil {
		_ = h.sessionMgr.Logout(sess.ID)
	}
	return true
}

// Search performs a general LDAP search with custom baseDN and filter
func (h *Handler) Search(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.SearchResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}
	access := h.config.AD.AccessFor(sess.MemberOf)
	if access == config.SearchDenied {
		slog.Warn("Search denied: user is not a member of any allowed group",
			"username", sess.Username,
			logKeyUserDN, sess.UserDN,
			"allowed_groups", h.config.AD.SearchAllowedGroups,
			"user_group_count", len(sess.MemberOf),
		)
		writeJSON(w, http.StatusForbidden, models.SearchResponse{
			Success: false,
			Error:   errMsgSearchNotPermitted,
		})
		return
	}

	// A scoped lead sees only members of the groups they lead. The in-scope groups are
	// resolved up front so the membership test runs against concrete DNs.
	scopeFilter := ""
	if access == config.SearchScoped {
		scopeDNs, err := h.leadScopeDNs(sess)
		if err != nil {
			slog.Error("Failed to resolve lead scope, denying search",
				logKeyUsername, sess.Username, "error", err)
			writeJSON(w, http.StatusInternalServerError, models.SearchResponse{
				Success: false,
				Error:   "Failed to resolve search scope",
			})
			return
		}
		// No in-scope groups means nothing is visible. Falling through here would run an
		// unscoped search, so this must deny.
		scopeFilter = config.LeadScopeFilter(scopeDNs)
		if scopeFilter == "" {
			slog.Warn("Search denied: lead scope resolved to no groups",
				logKeyUsername, sess.Username, logKeyUserDN, sess.UserDN)
			writeJSON(w, http.StatusForbidden, models.SearchResponse{
				Success: false,
				Error:   errMsgSearchNotPermitted,
			})
			return
		}
	}

	// Get parameters from query string (GET) or request body (POST)
	var baseDN, query, filter string
	var attributes []string
	var sizeLimit int

	if r.Method == http.MethodGet {
		baseDN = r.URL.Query().Get("baseDN")
		query = r.URL.Query().Get("query")
		filter = r.URL.Query().Get("filter")
		if attrs := r.URL.Query().Get("attributes"); attrs != "" {
			attributes = strings.Split(attrs, ",")
		}
		if limitStr := r.URL.Query().Get("sizeLimit"); limitStr != "" {
			_, _ = fmt.Sscanf(limitStr, "%d", &sizeLimit)
		}
	} else {
		var req models.SearchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, models.SearchResponse{
				Success: false,
				Error:   errMsgInvalidRequestBody,
			})
			return
		}
		baseDN = req.BaseDN
		query = req.Query
		filter = req.Filter
		attributes = req.Attributes
		sizeLimit = req.SizeLimit
	}

	// Use defaults if not provided
	if baseDN == "" {
		baseDN = h.config.AD.GetSearchBaseDN()
	}
	// query takes precedence over filter: build a safe, escaped filter server-side.
	if query != "" {
		escaped := ldap.EscapeFilter(query)
		filter = fmt.Sprintf(
			"(&%s(|(sAMAccountName=*%s*)(displayName=*%s*)(mail=*%s*)(cn=*%s*)))",
			h.config.AD.UserFilter, escaped, escaped, escaped, escaped,
		)
	} else if filter == "" {
		filter = h.config.AD.SearchFilter
	}
	// ANDed on last so neither a raw filter nor a custom baseDN can widen the scope.
	if scopeFilter != "" {
		filter = fmt.Sprintf("(&%s%s)", filter, scopeFilter)
		baseDN = h.config.AD.GetSearchBaseDN()
	}
	if len(attributes) == 0 {
		attributes = []string{"*"}
	}
	// Clamp to the configured cap: an unset (0) or oversized client limit would
	// otherwise let a single request pull the whole directory.
	if max := h.config.AD.MaxSearchResults; max > 0 && (sizeLimit <= 0 || sizeLimit > max) {
		sizeLimit = max
	}

	// Perform LDAP search
	searchReq := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		sizeLimit, 0, false,
		filter,
		attributes,
		nil,
	)

	sr, err := sess.Conn.Search(searchReq)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, models.SearchResponse{
			Success: false,
			Error:   fmt.Sprintf("Search failed: %v", err),
		})
		return
	}

	// Convert entries to response format, filtering out excluded OUs
	entries := make([]*models.SearchEntry, 0, len(sr.Entries))
	for _, entry := range sr.Entries {
		if h.isExcludedDN(entry.DN) {
			continue
		}
		attrs := make(map[string][]string)
		for _, attr := range entry.Attributes {
			attrs[attr.Name] = attr.Values
		}
		entries = append(entries, &models.SearchEntry{
			DN:         entry.DN,
			Attributes: attrs,
		})
	}

	writeJSON(w, http.StatusOK, models.SearchResponse{
		Success: true,
		Entries: entries,
		Count:   len(entries),
	})
}

// SessionInfo returns information about the current session
func (h *Handler) SessionInfo(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get("X-Session-ID")
	if sessionID == "" {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "Session ID is required",
		})
		return
	}

	info, err := h.sessionMgr.GetSessionInfo(sessionID)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, models.APIResponse{
			Success: false,
			Error:   err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, models.APIResponse{
		Success: true,
		Data:    info,
	})
}

// Helper functions

// isExcludedDN checks whether a DN contains any of the excluded object paths.
func (h *Handler) isExcludedDN(dn string) bool {
	dnLower := strings.ToLower(dn)
	for _, excluded := range h.config.AD.ExcludedObjects {
		if strings.Contains(dnLower, strings.ToLower(excluded)) {
			return true
		}
	}
	return false
}

// isExcludedGroup checks whether a group CN or DN matches the excluded groups list.
func (h *Handler) isExcludedGroup(cn, dn string) bool {
	for _, excluded := range h.config.AD.ExcludedGroups {
		excludedLower := strings.ToLower(excluded)
		if strings.ToLower(cn) == excludedLower || strings.EqualFold(dn, excluded) {
			return true
		}
	}
	return false
}

// findUser searches for a user and returns their details
func (h *Handler) findUser(conn *ldap.Conn, username string) (*models.User, error) {
	searchReq := ldap.NewSearchRequest(
		h.config.AD.GetSearchBaseDN(),
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		1, 0, false,
		fmt.Sprintf("(&%s(|(sAMAccountName=%s)(userPrincipalName=%s)(cn=%s)))",
			h.config.AD.UserFilter,
			ldap.EscapeFilter(username),
			ldap.EscapeFilter(username),
			ldap.EscapeFilter(username)),
		getUserAttributes(),
		nil,
	)

	sr, err := conn.Search(searchReq)
	if err != nil {
		return nil, err
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("user not found")
	}

	if h.isExcludedDN(sr.Entries[0].DN) {
		return nil, fmt.Errorf("user not found")
	}

	return entryToUser(sr.Entries[0]), nil
}

// findUserDN finds the DN for a user
func (h *Handler) findUserDN(conn *ldap.Conn, username string) (string, error) {
	searchReq := ldap.NewSearchRequest(
		h.config.AD.GetSearchBaseDN(),
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		1, 0, false,
		fmt.Sprintf("(&%s(|(sAMAccountName=%s)(userPrincipalName=%s)(cn=%s)))",
			h.config.AD.UserFilter,
			ldap.EscapeFilter(username),
			ldap.EscapeFilter(username),
			ldap.EscapeFilter(username)),
		[]string{"dn"},
		nil,
	)

	sr, err := conn.Search(searchReq)
	if err != nil {
		return "", err
	}

	if len(sr.Entries) == 0 {
		return "", fmt.Errorf("user not found")
	}

	if h.isExcludedDN(sr.Entries[0].DN) {
		return "", fmt.Errorf("user not found")
	}

	return sr.Entries[0].DN, nil
}

// findGroupDN finds the DN for a group
func (h *Handler) findGroupDN(conn *ldap.Conn, groupName string) (string, error) {
	searchReq := ldap.NewSearchRequest(
		h.config.AD.GetSearchBaseDN(),
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		1, 0, false,
		fmt.Sprintf("(&%s(|(sAMAccountName=%s)(cn=%s)))",
			h.config.AD.GroupFilter,
			ldap.EscapeFilter(groupName),
			ldap.EscapeFilter(groupName)),
		[]string{"dn"},
		nil,
	)

	sr, err := conn.Search(searchReq)
	if err != nil {
		return "", err
	}

	if len(sr.Entries) == 0 {
		return "", fmt.Errorf("group not found")
	}

	dn := sr.Entries[0].DN
	if h.isExcludedDN(dn) || h.isExcludedGroup(groupName, dn) {
		return "", fmt.Errorf("group not found")
	}

	return dn, nil
}

// getUserByDN retrieves a user by their DN
func (h *Handler) getUserByDN(conn *ldap.Conn, dn string) (*models.User, error) {
	searchReq := ldap.NewSearchRequest(
		dn,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1, 0, false,
		"(objectClass=*)",
		getUserAttributes(),
		nil,
	)

	sr, err := conn.Search(searchReq)
	if err != nil {
		return nil, err
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("user not found")
	}

	return entryToUser(sr.Entries[0]), nil
}

// getUserAttributes returns the list of user attributes to fetch
func getUserAttributes() []string {
	return []string{
		"dn",
		"sAMAccountName",
		"userPrincipalName",
		"displayName",
		"givenName",
		"sn",
		"mail",
		"department",
		"title",
		"manager",
		"memberOf",
		"description",
		"telephoneNumber",
		"mobile",
		"employeeID",
		"company",
		"streetAddress",
		"l",
		"st",
		"postalCode",
		"c",
		"whenCreated",
		"whenChanged",
		"userAccountControl",
		"pwdLastSet",
		"accountExpires",
		"msDS-UserPasswordExpiryTimeComputed",
	}
}

// entryToUser converts an LDAP entry to a User model
func entryToUser(entry *ldap.Entry) *models.User {
	user := &models.User{
		DN:                 entry.DN,
		SAMAccountName:     entry.GetAttributeValue("sAMAccountName"),
		UserPrincipalName:  entry.GetAttributeValue("userPrincipalName"),
		DisplayName:        entry.GetAttributeValue("displayName"),
		GivenName:          entry.GetAttributeValue("givenName"),
		Surname:            entry.GetAttributeValue("sn"),
		Email:              entry.GetAttributeValue("mail"),
		Department:         entry.GetAttributeValue("department"),
		Title:              entry.GetAttributeValue("title"),
		Manager:            entry.GetAttributeValue("manager"),
		MemberOf:           entry.GetAttributeValues("memberOf"),
		Description:        entry.GetAttributeValue("description"),
		TelephoneNumber:    entry.GetAttributeValue("telephoneNumber"),
		Mobile:             entry.GetAttributeValue("mobile"),
		EmployeeID:         entry.GetAttributeValue("employeeID"),
		Company:            entry.GetAttributeValue("company"),
		StreetAddress:      entry.GetAttributeValue("streetAddress"),
		City:               entry.GetAttributeValue("l"),
		State:              entry.GetAttributeValue("st"),
		PostalCode:         entry.GetAttributeValue("postalCode"),
		Country:            entry.GetAttributeValue("c"),
		WhenCreated:        entry.GetAttributeValue("whenCreated"),
		WhenChanged:        entry.GetAttributeValue("whenChanged"),
		PwdLastSet:         filetimeToUnixTime(entry.GetAttributeValue("pwdLastSet")),
		Enabled:            isUserEnabled(entry.GetAttributeValue("userAccountControl")),
		AccountExpires:     filetimeToUnixTime(entry.GetAttributeValue("accountExpires")),
		PasswordExpiryDate: filetimeToUnixTime(entry.GetAttributeValue("msDS-UserPasswordExpiryTimeComputed")),
	}

	return user
}

// isUserEnabled checks if user account is enabled based on userAccountControl
func isUserEnabled(uac string) bool {
	if uac == "" {
		return true // Default to enabled if not set
	}
	// UAC flag 0x0002 (2) means account is disabled
	var uacInt int
	if n, err := fmt.Sscanf(uac, "%d", &uacInt); err != nil || n != 1 {
		return true
	}
	return (uacInt & 0x0002) == 0
}

// writeJSON writes a JSON response
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		slog.Error("Error encoding JSON response", "error", err)
	}
}

// logLDAPError logs detailed LDAP error information for debugging
func logLDAPError(operation string, err error, context map[string]string) {
	attrs := []interface{}{
		"operation", operation,
		"error", err.Error(),
		"error_type", fmt.Sprintf("%T", err),
	}

	// Try to extract LDAP-specific error details
	if ldapErr, ok := err.(*ldap.Error); ok {
		attrs = append(attrs,
			"ldap_result_code", ldapErr.ResultCode,
			"ldap_result_description", ldap.LDAPResultCodeMap[ldapErr.ResultCode],
			"ldap_matched_dn", ldapErr.MatchedDN,
		)
		if ldapErr.Packet != nil {
			attrs = append(attrs, "ldap_packet", fmt.Sprintf("%v", ldapErr.Packet))
		}
	}

	// Add context information
	for key, value := range context {
		attrs = append(attrs, key, value)
	}

	slog.Error("LDAP operation failed", attrs...) //nolint:gosec // G706: structured logging with key-value pairs, not string interpolation
}

// filetimeToUnixTime converts a Windows FILETIME string to Unix time
// Returns nil for special AD values: 0 (not set/must change at next logon) and 0x7FFFFFFFFFFFFFFF (never expires)
func filetimeToUnixTime(filetimeStr string) *time.Time {
	// 0: The user must change their password at the next logon or value is not set
	if filetimeStr == "" || filetimeStr == "0" {
		return nil
	}

	val, err := strconv.ParseUint(filetimeStr, 10, 64)
	if err != nil {
		slog.Error("Cannot parse filetime", "value", filetimeStr, "error", err) //nolint:gosec // G706: structured logging with key-value pairs, not string interpolation
		return nil
	}

	// 0x7FFFFFFFFFFFFFFF (9223372036854775807) = never expires in Active Directory
	// Also check for values that would overflow or are unreasonably far in the future
	if val >= 9223372036854775807 {
		return nil
	}

	// Windows FILETIME epoch starts at January 1, 1601
	// Unix epoch starts at January 1, 1970
	// The difference is 116444736000000000 in 100-nanosecond intervals
	const windowsToUnixEpochDiff = 116444736000000000

	if val < windowsToUnixEpochDiff {
		// Invalid value - before Unix epoch
		return nil
	}

	// Subtract the Unix epoch difference
	val -= windowsToUnixEpochDiff

	// Convert from 100-nanosecond intervals to nanoseconds
	nanoseconds, _ := convertUint64ToInt64(val * 100)

	// Convert to UTC Go time.Time
	t := time.Unix(0, nanoseconds).UTC()
	return &t
}

// ChangeUserPassword changes the authenticated user's own password in Active Directory.
// Privileged resets are deliberately handled by ResetUserPassword instead.
func (h *Handler) ChangeUserPassword(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.APIResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}

	var req models.ChangeUserPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   errMsgInvalidRequestBody,
		})
		return
	}

	if req.NewPassword == "" {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "New password is required",
		})
		return
	}

	if req.OldPassword == "" {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "Current password is required",
		})
		return
	}

	if !meetsPasswordComplexity(req.NewPassword) {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   errMsgPasswordComplexity,
		})
		return
	}

	userDN := sess.UserDN
	modifyReq := ldap.NewModifyRequest(userDN, nil)
	modifyReq.Delete("unicodePwd", []string{string(encodeADPassword(req.OldPassword))})
	modifyReq.Add("unicodePwd", []string{string(encodeADPassword(req.NewPassword))})

	if err := sess.Conn.Modify(modifyReq); err != nil {
		logLDAPError("ChangeUserPassword", err, map[string]string{
			logKeyUserDN: userDN,
		})

		if strings.Contains(err.Error(), "Insufficient Access") ||
			strings.Contains(err.Error(), "LDAP Result Code 50") {
			writeJSON(w, http.StatusForbidden, models.APIResponse{
				Success: false,
				Error:   "Permission denied: insufficient rights to change password",
			})
			return
		}

		if strings.Contains(err.Error(), "Constraint Violation") ||
			strings.Contains(err.Error(), "LDAP Result Code 19") {
			writeJSON(w, http.StatusBadRequest, models.APIResponse{
				Success: false,
				Error:   "Password does not meet complexity or history requirements",
			})
			return
		}

		if strings.Contains(err.Error(), "Invalid Credentials") ||
			strings.Contains(err.Error(), "LDAP Result Code 49") {
			writeJSON(w, http.StatusUnauthorized, models.APIResponse{
				Success: false,
				Error:   "Current password is incorrect",
			})
			return
		}

		writeJSON(w, http.StatusInternalServerError, models.APIResponse{
			Success: false,
			Error:   fmt.Sprintf("Failed to change password: %v", err),
		})
		return
	}

	slog.Info("Password changed successfully", logKeyUserDN, userDN) //nolint:gosec // G706: structured logging with key-value pairs, not string interpolation

	writeJSON(w, http.StatusOK, models.APIResponse{
		Success: true,
		Message: "Password changed successfully",
	})
}

// ResetUserPassword performs a privileged password reset for the username in the URL.
// Application authorization is checked before AD is contacted; AD permissions remain
// the final authority over whether the caller's LDAP connection may replace unicodePwd.
func (h *Handler) ResetUserPassword(w http.ResponseWriter, r *http.Request) {
	targetUsername := mux.Vars(r)["username"]
	actor := "unknown"
	targetDN := ""
	auditStatus := "denied"
	defer func() {
		slog.Info("Password reset audit",
			"reset_by", actor,
			"target", targetUsername,
			"target_dn", targetDN,
			"status", auditStatus,
		) //nolint:gosec // G706: structured logging with key-value pairs, not string interpolation
	}()

	sess := middleware.GetSessionFromContext(r.Context())
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, models.APIResponse{
			Success: false,
			Error:   errMsgSessionNotFound,
		})
		return
	}
	actor = sess.Username

	if targetUsername == "" {
		auditStatus = "failed"
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "Username is required",
		})
		return
	}

	if !h.config.AD.CanResetPasswordFor(sess.MemberOf) {
		writeJSON(w, http.StatusForbidden, models.APIResponse{
			Success: false,
			Error:   "Password reset is not permitted for this user",
		})
		return
	}

	auditStatus = "failed"
	var req models.ResetUserPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   errMsgInvalidRequestBody,
		})
		return
	}
	if req.NewPassword == "" {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   "New password is required",
		})
		return
	}
	if !meetsPasswordComplexity(req.NewPassword) {
		writeJSON(w, http.StatusBadRequest, models.APIResponse{
			Success: false,
			Error:   errMsgPasswordComplexity,
		})
		return
	}

	var err error
	targetDN, err = h.findUserDN(sess.Conn, targetUsername)
	if err != nil {
		writeJSON(w, http.StatusNotFound, models.APIResponse{
			Success: false,
			Error:   "User not found",
		})
		return
	}

	modifyReq := ldap.NewModifyRequest(targetDN, nil)
	modifyReq.Replace("unicodePwd", []string{string(encodeADPassword(req.NewPassword))})
	if err := sess.Conn.Modify(modifyReq); err != nil {
		logLDAPError("ResetUserPassword", err, map[string]string{
			"reset_by":   actor,
			"target":     targetUsername, //nolint:goconst // log field name is part of the structured log schema
			logKeyUserDN: targetDN,
		})

		if strings.Contains(err.Error(), "Insufficient Access") ||
			strings.Contains(err.Error(), "LDAP Result Code 50") {
			writeJSON(w, http.StatusForbidden, models.APIResponse{
				Success: false,
				Error:   "Permission denied: insufficient rights to reset password",
			})
			return
		}
		if strings.Contains(err.Error(), "Constraint Violation") ||
			strings.Contains(err.Error(), "LDAP Result Code 19") {
			writeJSON(w, http.StatusBadRequest, models.APIResponse{
				Success: false,
				Error:   "Password does not meet complexity or history requirements",
			})
			return
		}

		writeJSON(w, http.StatusInternalServerError, models.APIResponse{
			Success: false,
			Error:   fmt.Sprintf("Failed to reset password: %v", err),
		})
		return
	}

	auditStatus = "success"
	writeJSON(w, http.StatusOK, models.APIResponse{
		Success: true,
		Message: "Password reset successfully",
	})
}

// meetsPasswordComplexity reports whether a password satisfies the minimum rules the
// UI advertises. Active Directory enforces the domain policy independently and may
// reject a password this accepts; the check exists so the documented rules hold for
// callers that never load the UI, not to replace directory policy.
//
// Length is counted in runes so a multi-byte password is not over-counted by len().
func meetsPasswordComplexity(password string) bool {
	var hasNumber, hasCapital, hasSpecial bool
	length := 0

	for _, r := range password {
		length++
		switch {
		case unicode.IsDigit(r):
			hasNumber = true
		case unicode.IsUpper(r):
			hasCapital = true
		case strings.ContainsRune(specialPasswordChars, r):
			hasSpecial = true
		}
	}

	return length >= minPasswordLen && hasNumber && hasCapital && hasSpecial
}

// encodeADPassword returns the quoted UTF-16LE representation required by Active
// Directory's unicodePwd attribute. Passwords must only be sent over TLS/LDAPS.
func encodeADPassword(password string) []byte {
	quoted := `"` + password + `"`
	encoded := utf16.Encode([]rune(quoted))
	result := make([]byte, len(encoded)*2)
	for i, value := range encoded {
		result[i*2] = byte(value) // #nosec G115 -- intentional low byte for UTF-16LE
		result[i*2+1] = byte(value >> 8)
	}
	return result
}

func convertUint64ToInt64(u uint64) (int64, error) {
	if u > math.MaxInt64 {
		return 0, fmt.Errorf("uint64 value %d is too large to fit into int64", u)
	}
	return int64(u), nil
}
