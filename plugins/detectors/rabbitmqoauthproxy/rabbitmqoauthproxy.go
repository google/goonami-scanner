/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package rabbitmqoauthproxy provides a Goonami detector for GHSA-cfvg-5q96-8mhm
// (RabbitMQ Management Plugin OAuth2 token proxy authentication bypass).
package rabbitmqoauthproxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	"github.com/google/goonami-scanner/core/net/netservice"

	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
	tpb "google.golang.org/protobuf/types/known/timestamppb"
)

const (
	moduleName = "dt/rabbitmqoauthproxy"

	bootstrapPath       = "js/oidc-oauth/bootstrap.js"
	tokenEndpointPrefix = "js/oidc-oauth/token-endpoint/"
	whoamiPath          = "api/whoami"

	defaultResourceID   = "rabbitmq"
	maxResponseBytes    = 256 * 1024
	maxResourceServers  = 8
	minSignatureBytes   = 16
	maxJWTLen           = 16 * 1024
	jwtClockSkewSec     = 300
	maxIdentifierLen    = 256
	maxScopesLen        = 1024
	maxDetailFieldRunes = 128
	maxDetailTagRunes   = 64
	maxDetailURLRunes   = 512
	maxWhoamiTags       = 16
)

var (
	base64URLSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	jwsAlgPattern           = regexp.MustCompile(`^[A-Za-z0-9_-]{2,16}$`)
	jsBoolVarPattern        = regexp.MustCompile(`(?m)\b(?:var|let|const)?\s*([A-Za-z0-9_]+)\s*=\s*(true|false)\b`)
	jsStringVarPattern      = regexp.MustCompile(`(?m)\b(?:var|let|const)?\s*([A-Za-z0-9_]+)\s*=\s*["']([^"'\\]+)["']`)

	browserOnlyOIDCScopes = map[string]bool{
		"openid":         true,
		"profile":        true,
		"email":          true,
		"offline_access": true,
	}
)

type oauthProxyTarget struct {
	resourceID   string
	clientID     string
	scopes       string
	explicitProx bool
}

type mintedToken struct {
	accessToken string
	alg         string
	subject     string
}

type mintedTokenEvidence struct {
	discoveryURL     string
	tokenEndpointURL string
	resourceID       string
	clientID         string
	jwtAlg           string
	jwtSubject       string
	whoamiVerified   bool
	whoamiUser       string
	whoamiTags       []string
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Error       string `json:"error"`
}

type whoamiResponse struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

// Module implements the dt/rabbitmqoauthproxy vulnerability detector.
type Module struct {
	*module.BaseModule
	coreConfig *config.Config
	nowFn      func() time.Time
	clientOnce sync.Once
	httpClient goohttp.Client
	clientErr  error
}

func init() {
	module.RegisterDetector(moduleName, New)
}

// New returns a new instance of the RabbitMQ OAuth2 token proxy auth bypass detector.
func New(ctx context.Context, cfg *config.Config) (module.VulnDetector, error) {
	return &Module{
		BaseModule: module.NewBaseModule(moduleName),
		coreConfig: cfg,
		nowFn:      time.Now,
	}, nil
}

func (m *Module) getClient() (goohttp.Client, error) {
	m.clientOnce.Do(func() {
		opts := goohttp.DefaultClientOptions()
		opts.DisableFollowRedirects = true
		m.httpClient, m.clientErr = goohttp.NewClient(m.coreConfig, opts)
	})
	return m.httpClient, m.clientErr
}

// Advisories returns the vulnerability advisory detected by this module.
func (m *Module) Advisories() []*vpb.Vulnerability {
	return []*vpb.Vulnerability{baseVulnerability()}
}

func baseVulnerability() *vpb.Vulnerability {
	return vpb.Vulnerability_builder{
		MainId: vpb.VulnerabilityId_builder{
			Publisher: "GOOGLE",
			Value:     "GHSA-cfvg-5q96-8mhm",
		}.Build(),
		RelatedId: []*vpb.VulnerabilityId{
			vpb.VulnerabilityId_builder{
				Publisher: "GHSA",
				Value:     "GHSA-cfvg-5q96-8mhm",
			}.Build(),
		},
		Severity: vpb.Severity_CRITICAL,
		Title:    "RabbitMQ Management Plugin OAuth2 Token Proxy Authentication Bypass (GHSA-cfvg-5q96-8mhm)",
		Description: "The RabbitMQ Management Plugin exposes an unauthenticated OAuth2 token proxy " +
			"endpoint (/js/oidc-oauth/token-endpoint/:id) that omits caller authorization and " +
			"grant_type validation when a confidential OAuth2 client secret " +
			"(management.oauth_client_secret) is configured. An unauthenticated attacker can read " +
			"/js/oidc-oauth/bootstrap.js to obtain the configured resource server ID and OAuth2 " +
			"client ID, then submit a client_credentials token request to the proxy endpoint, " +
			"causing RabbitMQ to inject its stored confidential client secret and mint a valid " +
			"signed OAuth2 access token from the identity provider.",
		Recommendation: "Upgrade RabbitMQ to version 4.2.13, 4.3.8, 4.4.1, or later, which restricts " +
			"the OAuth2 token proxy endpoint strictly to authorization_code and refresh_token grant " +
			"types. As an immediate workaround, remove management.oauth_client_secret or restrict " +
			"network access to the RabbitMQ Management HTTP listener.",
	}.Build()
}

// Detect probes web services for unauthenticated OAuth2 token minting via the RabbitMQ
// Management Plugin token proxy endpoint.
func (m *Module) Detect(ctx context.Context, service *nspb.NetworkService) (*dpb.DetectionReportList, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !netservice.IsWebService(service) {
		return nil, nil
	}
	ctx = log.ContextForModuleAndService(ctx, m.Name(), service) // NOMUTANTS -- diagnostic context tag only

	svcOpts := goohttp.DefaultClientOptions()
	if err := svcOpts.LoadAuthorities(service); err != nil {
		return nil, nil
	}
	rootURLs, err := candidateRootURLs(service, svcOpts)
	if err != nil {
		return nil, nil
	}

	client, err := m.getClient()
	if err != nil {
		return nil, err
	}

	for _, rootURL := range rootURLs {
		discoveryURL, targets, err := discoverOAuthProxyTargets(ctx, client, rootURL)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			log.DebugContextf(ctx, log.DebugLevelService, "HTTP bootstrap probe failed for %s: %v", rootURL, err) // NOMUTANTS -- debug log only
			return nil, nil
		}
		if len(targets) == 0 {
			continue
		}
		evidence := probeProxyTargets(ctx, client, svcOpts, rootURL, discoveryURL, targets, m.nowFn())
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if evidence != nil {
			log.InfoContextf( // NOMUTANTS -- informational log only
				ctx,
				"Confirmed unauthenticated OAuth2 token proxy minting at %s (resource_id=%q)",
				sanitizeDetailURL(evidence.tokenEndpointURL),
				sanitizeDetailField(evidence.resourceID, maxDetailFieldRunes),
			)
			return buildDetectionReport(service, evidence), nil
		}
		return nil, nil
	}

	return nil, nil
}

func candidateRootURLs(service *nspb.NetworkService, opts *goohttp.ClientOptions) ([]string, error) {
	webRoot, err := netservice.BuildWebRoot(service)
	if err != nil {
		return nil, err
	}
	baseURL, err := url.Parse(webRoot + "/")
	if err != nil { // NOMUTANTS -- BuildWebRoot always produces a valid URL when err == nil
		return nil, err
	}
	defaultRoot := baseURL.String()

	appRoot := strings.TrimSpace(service.GetServiceContext().GetWebServiceContext().GetApplicationRoot())
	if resolved, ok := resolveApplicationRoot(baseURL, appRoot, opts); ok && resolved != defaultRoot {
		return []string{resolved, defaultRoot}, nil
	}
	return []string{defaultRoot}, nil
}

func isDisallowedDecodedAppPath(p string) bool {
	return containsControlRune(p) ||
		strings.ContainsRune(p, '\\') ||
		strings.Contains(p, "//") ||
		hasDotSegment(p)
}

func resolveApplicationRoot(baseURL *url.URL, appRoot string, opts *goohttp.ClientOptions) (string, bool) {
	if appRoot == "" || appRoot == "/" {
		return "", false
	}
	if containsControlRune(appRoot) ||
		strings.ContainsAny(appRoot, "?#\\") ||
		strings.HasPrefix(appRoot, "//") {
		return "", false
	}

	if strings.Contains(appRoot, "://") {
		u, err := url.Parse(appRoot)
		if err != nil ||
			!strings.EqualFold(u.Scheme, baseURL.Scheme) ||
			u.User != nil ||
			u.Host == "" ||
			effectivePort(u) != effectivePort(baseURL) ||
			!opts.IsAuthorityAllowed(u) ||
			isDisallowedDecodedAppPath(u.Path) {
			return "", false
		}
		trimmed := strings.Trim(u.Path, "/")
		if trimmed == "" {
			return "", false
		}
		u.Path = "/" + trimmed + "/"
		u.RawPath = ""
		if goohttp.IsURLPathForbidden(u, opts.ForbiddenPaths) {
			return "", false
		}
		return u.String(), true
	}

	decodedPath, err := url.PathUnescape(appRoot)
	if err != nil ||
		strings.Contains(decodedPath, ":") ||
		isDisallowedDecodedAppPath(decodedPath) {
		return "", false
	}
	trimmed := strings.Trim(decodedPath, "/")
	if trimmed == "" {
		return "", false
	}
	joined := *baseURL
	joined.Path = "/" + trimmed + "/"
	joined.RawPath = ""
	if goohttp.IsURLPathForbidden(&joined, opts.ForbiddenPaths) {
		return "", false
	}
	return joined.String(), true
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func containsControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasDotSegment(raw string) bool {
	for _, seg := range strings.FieldsFunc(raw, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func isValidResourceID(s string) bool {
	if s == "" || len(s) > maxIdentifierLen || containsControlRune(s) || strings.ContainsRune(s, '\\') {
		return false
	}
	return !hasDotSegment(s)
}

func isValidIdentifier(s string) bool {
	return s != "" && len(s) <= maxIdentifierLen && !containsControlRune(s)
}

func isValidScopes(s string) bool {
	return len(s) <= maxScopesLen && !containsControlRune(s)
}

func discoverOAuthProxyTargets(
	ctx context.Context,
	client goohttp.Client,
	rootURL string,
) (string, []oauthProxyTarget, error) {
	discoveryURL := rootURL + bootstrapPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return discoveryURL, nil, err
	}
	req.Close = true
	req.Header.Set("Accept", "application/javascript, text/javascript, */*")

	resp, err := client.Do(req)
	if err != nil {
		return discoveryURL, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return discoveryURL, nil, nil
	}
	bodyBytes, err := goohttp.ReadBody(resp, maxResponseBytes) // NOMUTANTS -- defensive body size cap
	if err != nil && !errors.Is(err, goohttp.ErrPageTooBig) {
		return discoveryURL, nil, err
	}

	targets := parseBootstrapTargets(string(bodyBytes))
	return discoveryURL, targets, nil
}

func parseBootstrapTargets(jsBody string) []oauthProxyTarget {
	if jsonArg, ok := extractSetOAuthSettingsJSON(jsBody); ok {
		return parseOAuthSettingsJSON(jsonArg)
	}
	return parseLegacyJSVariables(jsBody)
}

func extractSetOAuthSettingsJSON(jsBody string) (string, bool) {
	const callPrefix = "set_oauth_settings("
	idx := strings.Index(jsBody, callPrefix)
	if idx < 0 {
		return "", false
	}
	rest := jsBody[idx+len(callPrefix):]
	startBrace := strings.IndexByte(rest, '{')
	if startBrace < 0 {
		return "", false
	}
	rest = rest[startBrace:]

	depth := 0
	inString := false
	escaped := false
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}
		switch ch {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return rest[:i+1], true
			}
		}
	}
	return "", false
}

func parseOAuthSettingsJSON(jsonText string) []oauthProxyTarget {
	var root map[string]any
	if err := json.Unmarshal([]byte(jsonText), &root); err != nil {
		return nil
	}
	if enabled, hasEnabled := optionalBool(root, "oauth_enabled"); hasEnabled && !enabled {
		return nil
	}

	topClientID := stringField(root, "oauth_client_id")
	topResourceID := stringField(root, "oauth_resource_id")
	topScopes := stringField(root, "oauth_scopes")
	topUseProxy, hasTopUseProxy := resolveUseProxyFlag(root)

	var targets []oauthProxyTarget
	hasServerEntries := false
	if rawServers, exists := root["oauth_resource_servers"]; exists && rawServers != nil {
		targets, hasServerEntries = extractResourceServerTargets(
			rawServers, topClientID, topScopes, topUseProxy, hasTopUseProxy,
		)
	}
	if !hasServerEntries && (!hasTopUseProxy || topUseProxy) && topClientID != "" {
		resID := topResourceID
		if resID == "" {
			resID = defaultResourceID
		}
		if isValidResourceID(resID) && isValidIdentifier(topClientID) && isValidScopes(topScopes) {
			targets = append(targets, oauthProxyTarget{
				resourceID:   resID,
				clientID:     topClientID,
				scopes:       topScopes,
				explicitProx: hasTopUseProxy && topUseProxy,
			})
		}
	}

	targets = deduplicateTargets(targets)
	if len(targets) > maxResourceServers {
		targets = targets[:maxResourceServers]
	}
	return targets
}

func deduplicateTargets(targets []oauthProxyTarget) []oauthProxyTarget {
	if len(targets) <= 1 {
		return targets
	}
	seen := make(map[string]bool, len(targets))
	deduped := make([]oauthProxyTarget, 0, len(targets))
	for _, t := range targets {
		key := t.resourceID + "\x00" + t.clientID
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, t)
	}
	return deduped
}

func extractResourceServerTargets(
	rawServers any,
	topClientID, topScopes string,
	topUseProxy, hasTopUseProxy bool,
) ([]oauthProxyTarget, bool) {
	var candidates []oauthProxyTarget
	hasServerEntries := false

	switch typed := rawServers.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, mapKey := range keys {
			entryMap, ok := typed[mapKey].(map[string]any)
			if !ok {
				continue
			}
			hasServerEntries = true
			if target, ok := buildResourceServerTarget(
				mapKey, entryMap, topClientID, topScopes, topUseProxy, hasTopUseProxy,
			); ok {
				candidates = append(candidates, target)
			}
		}
	case []any:
		for _, elem := range typed {
			entryMap, ok := elem.(map[string]any)
			if !ok {
				continue
			}
			hasServerEntries = true
			if target, ok := buildResourceServerTarget(
				"", entryMap, topClientID, topScopes, topUseProxy, hasTopUseProxy,
			); ok {
				candidates = append(candidates, target)
			}
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].explicitProx && !candidates[j].explicitProx
	})
	return candidates, hasServerEntries
}

func buildResourceServerTarget(
	fallbackID string,
	entry map[string]any,
	topClientID string,
	topScopes string,
	topUseProxy bool,
	hasTopUseProxy bool,
) (oauthProxyTarget, bool) {
	if disabled, hasDisabled := optionalBool(entry, "disabled"); hasDisabled && disabled {
		return oauthProxyTarget{}, false
	}
	useProxy, hasUseProxy := resolveUseProxyFlag(entry)
	if !hasUseProxy && hasTopUseProxy {
		useProxy = topUseProxy
		hasUseProxy = true
	}
	if hasUseProxy && !useProxy {
		return oauthProxyTarget{}, false
	}

	resID := stringField(entry, "id")
	if resID == "" {
		resID = strings.TrimSpace(fallbackID)
	}
	clientID := firstNonEmptyClaim(entry, "oauth_client_id", "client_id")
	if clientID == "" {
		clientID = topClientID
	}
	scopes := firstNonEmptyClaim(entry, "oauth_scopes", "scopes", "scope")
	if scopes == "" {
		scopes = topScopes
	}
	if !isValidResourceID(resID) || !isValidIdentifier(clientID) || !isValidScopes(scopes) {
		return oauthProxyTarget{}, false
	}
	return oauthProxyTarget{
		resourceID:   resID,
		clientID:     clientID,
		scopes:       scopes,
		explicitProx: hasUseProxy && useProxy,
	}, true
}

func parseLegacyJSVariables(jsBody string) []oauthProxyTarget {
	boolVars := map[string]bool{}
	for _, m := range jsBoolVarPattern.FindAllStringSubmatch(jsBody, -1) {
		boolVars[m[1]] = (m[2] == "true")
	}
	if enabled, ok := boolVars["oauth_enabled"]; ok && !enabled {
		return nil
	}
	if useProxy, ok := boolVars["use_token_endpoint_proxy"]; ok && !useProxy {
		return nil
	}
	if useProxy, ok := boolVars["oauth_use_token_endpoint_proxy"]; ok && !useProxy {
		return nil
	}

	strVars := map[string]string{}
	for _, m := range jsStringVarPattern.FindAllStringSubmatch(jsBody, -1) {
		strVars[m[1]] = strings.TrimSpace(m[2])
	}
	clientID := strVars["oauth_client_id"]
	if clientID == "" {
		return nil
	}
	_, hasEnabled := boolVars["oauth_enabled"]
	_, hasProvider := strVars["oauth_provider_url"]
	_, hasResource := strVars["oauth_resource_id"]
	if !hasEnabled && !hasProvider && !hasResource {
		return nil
	}

	resID := strVars["oauth_resource_id"]
	if resID == "" {
		resID = defaultResourceID
	}
	scopes := strVars["oauth_scopes"]
	if !isValidResourceID(resID) || !isValidIdentifier(clientID) || !isValidScopes(scopes) {
		return nil
	}
	return []oauthProxyTarget{{
		resourceID:   resID,
		clientID:     clientID,
		scopes:       scopes,
		explicitProx: true,
	}}
}

func resolveUseProxyFlag(m map[string]any) (bool, bool) {
	if v, ok := optionalBool(m, "use_token_endpoint_proxy"); ok {
		return v, true
	}
	return optionalBool(m, "oauth_use_token_endpoint_proxy")
}

func optionalBool(m map[string]any, key string) (bool, bool) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return false, false
	}
	b, ok := raw.(bool)
	return b, ok
}

func stringField(m map[string]any, key string) string {
	raw, exists := m[key]
	if !exists || raw == nil {
		return ""
	}
	s, ok := raw.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func probeProxyTargets(
	ctx context.Context,
	client goohttp.Client,
	opts *goohttp.ClientOptions,
	rootURL string,
	discoveryURL string,
	targets []oauthProxyTarget,
	now time.Time,
) *mintedTokenEvidence {
	for _, target := range targets {
		tokenEndpointURL := rootURL + tokenEndpointPrefix + url.PathEscape(target.resourceID)
		parsedTokenURL, err := url.Parse(tokenEndpointURL)
		if err != nil || goohttp.IsURLPathForbidden(parsedTokenURL, opts.ForbiddenPaths) {
			continue
		}

		minted, err := tryMintClientCredentialsToken(
			ctx, client, tokenEndpointURL, target, now,
		)
		if err != nil {
			log.DebugContextf(ctx, log.DebugLevelService, "Token proxy request failed for %s: %v", tokenEndpointURL, err) // NOMUTANTS -- debug log only
			return nil
		}
		if minted == nil {
			continue
		}

		whoamiVerified, whoamiUser, whoamiTags := verifyTokenAgainstWhoami(
			ctx, client, rootURL+whoamiPath, minted.accessToken,
		)
		return &mintedTokenEvidence{
			discoveryURL:     discoveryURL,
			tokenEndpointURL: tokenEndpointURL,
			resourceID:       target.resourceID,
			clientID:         target.clientID,
			jwtAlg:           minted.alg,
			jwtSubject:       minted.subject,
			whoamiVerified:   whoamiVerified,
			whoamiUser:       whoamiUser,
			whoamiTags:       whoamiTags,
		}
	}
	return nil
}

func tryMintClientCredentialsToken(
	ctx context.Context,
	client goohttp.Client,
	tokenEndpointURL string,
	target oauthProxyTarget,
	now time.Time,
) (*mintedToken, error) {
	status, contentType, body, err := postTokenRequest(ctx, client, tokenEndpointURL, target.clientID, "")
	if err != nil {
		return nil, err
	}
	if status == http.StatusOK {
		return parseAndValidateTokenResponse(contentType, body, now), nil
	}

	errCode := parseOAuthErrorCode(body)
	if status == http.StatusBadRequest && errCode == "unsupported_grant_type" {
		return nil, nil
	}

	fallbackScopes := filterClientCredentialsScopes(target.scopes)
	if status == http.StatusBadRequest &&
		(errCode == "invalid_scope" || errCode == "invalid_request") &&
		fallbackScopes != "" {
		status2, contentType2, body2, err2 := postTokenRequest(
			ctx, client, tokenEndpointURL, target.clientID, fallbackScopes,
		)
		if err2 != nil {
			return nil, err2
		}
		if status2 == http.StatusOK {
			return parseAndValidateTokenResponse(contentType2, body2, now), nil
		}
	}
	return nil, nil
}

func filterClientCredentialsScopes(rawScopes string) string {
	fields := strings.Fields(rawScopes)
	if len(fields) == 0 {
		return ""
	}
	var nonOIDC []string
	for _, s := range fields {
		if !browserOnlyOIDCScopes[strings.ToLower(s)] {
			nonOIDC = append(nonOIDC, s)
		}
	}
	if len(nonOIDC) > 0 {
		return strings.Join(nonOIDC, " ")
	}
	return strings.Join(fields, " ")
}

func postTokenRequest(
	ctx context.Context,
	client goohttp.Client,
	tokenEndpointURL string,
	clientID string,
	scopes string,
) (int, string, []byte, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", clientID)
	if scopes != "" {
		form.Set("scope", scopes)
	}

	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, tokenEndpointURL, strings.NewReader(form.Encode()),
	)
	if err != nil {
		return 0, "", nil, err
	}
	req.Close = true
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()

	respBytes, err := goohttp.ReadBody(resp, maxResponseBytes) // NOMUTANTS -- defensive body size cap
	if err != nil && !errors.Is(err, goohttp.ErrPageTooBig) {
		return 0, "", nil, err
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), respBytes, nil
}

func parseOAuthErrorCode(body []byte) string {
	var parsed tokenResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ""
	}
	return strings.TrimSpace(parsed.Error)
}

func parseAndValidateTokenResponse(contentType string, body []byte, now time.Time) *mintedToken {
	if !isJSONContentType(contentType) {
		return nil
	}
	var parsed tokenResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil
	}
	if strings.TrimSpace(parsed.Error) != "" {
		return nil
	}
	tokenType := strings.TrimSpace(parsed.TokenType)
	if tokenType != "" && !strings.EqualFold(tokenType, "Bearer") {
		return nil
	}
	token := strings.TrimSpace(parsed.AccessToken)
	alg, subject, ok := validateSignedJWT(token, now)
	if !ok {
		return nil
	}
	return &mintedToken{
		accessToken: token,
		alg:         alg,
		subject:     subject,
	}
}

func isJSONContentType(contentType string) bool {
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func validateSignedJWT(token string, now time.Time) (string, string, bool) {
	if token == "" || len(token) > maxJWTLen {
		return "", "", false
	}
	segments := strings.Split(token, ".")
	if len(segments) != 3 {
		return "", "", false
	}
	for _, seg := range segments {
		if seg == "" || !base64URLSegmentPattern.MatchString(seg) {
			return "", "", false
		}
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(segments[0])
	if err != nil {
		return "", "", false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return "", "", false
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(segments[2])
	if err != nil || len(sigBytes) < minSignatureBytes {
		return "", "", false
	}

	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return "", "", false
	}
	alg := stringField(header, "alg")
	if !jwsAlgPattern.MatchString(alg) || strings.EqualFold(alg, "none") {
		return "", "", false
	}

	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return "", "", false
	}
	subject := firstNonEmptyClaim(claims, "sub", "client_id", "azp")
	if subject == "" {
		return "", "", false
	}
	if !hasValidIssuerAndExpiry(claims, now) {
		return "", "", false
	}

	return alg, subject, true
}

func firstNonEmptyClaim(claims map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := stringField(claims, k); v != "" {
			return v
		}
	}
	return ""
}

func hasValidIssuerAndExpiry(claims map[string]any, now time.Time) bool {
	hasIss := stringField(claims, "iss") != ""
	hasValidExp := false

	if rawExp, exists := claims["exp"]; exists && rawExp != nil {
		expNum, ok := rawExp.(float64)
		if !ok || math.IsNaN(expNum) || math.IsInf(expNum, 0) {
			return false
		}
		minValidExp := max(int64(0), now.Unix()-jwtClockSkewSec)
		if !(expNum > float64(minValidExp)) {
			return false
		}
		hasValidExp = true
	}
	return hasIss || hasValidExp
}

func verifyTokenAgainstWhoami(
	ctx context.Context,
	client goohttp.Client,
	whoamiURL string,
	accessToken string,
) (bool, string, []string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, whoamiURL, nil)
	if err != nil {
		return false, "", nil
	}
	req.Close = true
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		log.DebugContextf(ctx, log.DebugLevelService, "Optional /api/whoami check failed for %s: %v", whoamiURL, err) // NOMUTANTS -- debug log only
		return false, "", nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK || !isJSONContentType(resp.Header.Get("Content-Type")) {
		return false, "", nil
	}
	bodyBytes, err := goohttp.ReadBody(resp, maxResponseBytes) // NOMUTANTS -- defensive body size cap
	if err != nil && !errors.Is(err, goohttp.ErrPageTooBig) {
		return false, "", nil
	}
	var parsed whoamiResponse
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		return false, "", nil
	}
	name := strings.TrimSpace(parsed.Name)
	if name == "" {
		return false, "", nil
	}
	return true, name, parsed.Tags
}

func sanitizeDetailField(value string, maxRunes int) string {
	var b strings.Builder
	for _, r := range value {
		if unicode.IsControl(r) || r == '"' || r == '`' || r == '@' {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	collapsed := strings.Join(strings.Fields(b.String()), " ")
	runes := []rune(collapsed)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return collapsed
}

func sanitizeDetailURL(rawURL string) string {
	var b strings.Builder
	for _, r := range rawURL {
		switch {
		case unicode.IsControl(r) || unicode.IsSpace(r):
			continue
		case r == '@':
			b.WriteString("%40")
		case r == '"':
			b.WriteString("%22")
		case r == '`':
			b.WriteString("%60")
		default:
			b.WriteRune(r)
		}
	}
	runes := []rune(b.String())
	if len(runes) > maxDetailURLRunes {
		return string(runes[:maxDetailURLRunes])
	}
	return b.String()
}

func formatSanitizedTags(tags []string) string {
	var formatted []string
	for _, tag := range tags {
		s := sanitizeDetailField(tag, maxDetailTagRunes)
		if s == "" {
			continue
		}
		formatted = append(formatted, `"`+s+`"`)
		if len(formatted) >= maxWhoamiTags {
			break
		}
	}
	return "[" + strings.Join(formatted, ", ") + "]"
}

func buildDetectionReport(service *nspb.NetworkService, ev *mintedTokenEvidence) *dpb.DetectionReportList {
	detail := fmt.Sprintf(
		`Unauthenticated OAuth2 client_credentials token minted via %s (bootstrap %s, `+
			`resource_server_id="%s", oauth_client_id="%s", jws_alg="%s", subject="%s"`,
		sanitizeDetailURL(ev.tokenEndpointURL),
		sanitizeDetailURL(ev.discoveryURL),
		sanitizeDetailField(ev.resourceID, maxDetailFieldRunes),
		sanitizeDetailField(ev.clientID, maxDetailFieldRunes),
		sanitizeDetailField(ev.jwtAlg, maxDetailFieldRunes),
		sanitizeDetailField(ev.jwtSubject, maxDetailFieldRunes),
	)
	if ev.whoamiVerified {
		detail += fmt.Sprintf(
			`, /api/whoami authenticated as "%s" with tags=%s)`,
			sanitizeDetailField(ev.whoamiUser, maxDetailFieldRunes),
			formatSanitizedTags(ev.whoamiTags),
		)
	} else {
		detail += ", /api/whoami not confirmed)"
	}

	vuln := baseVulnerability()
	vuln.SetAdditionalDetails([]*vpb.AdditionalDetail{
		vpb.AdditionalDetail_builder{
			TextData: vpb.TextData_builder{
				Text: detail,
			}.Build(),
		}.Build(),
	})

	return dpb.DetectionReportList_builder{
		DetectionReports: []*dpb.DetectionReport{
			dpb.DetectionReport_builder{
				TargetInfo: rpb.TargetInfo_builder{
					NetworkEndpoints: []*npb.NetworkEndpoint{
						service.GetNetworkEndpoint(),
					},
				}.Build(),
				NetworkService:     service,
				DetectionTimestamp: tpb.Now(),
				DetectionStatus:    dpb.DetectionStatus_VULNERABILITY_VERIFIED,
				Vulnerability:      vuln,
			}.Build(),
		},
	}.Build()
}
