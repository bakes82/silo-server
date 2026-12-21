package apiv2

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/Silo-Server/silo-server/internal/auth"
	"github.com/Silo-Server/silo-server/internal/plugins"
)

type AdminPluginPermissionService interface {
	Permissions(context.Context, int) (*plugins.PluginPermissions, error)
	Approve(context.Context, int, int, string, []string, plugins.ApprovalCheck) (*plugins.PluginPermissions, error)
	Revoke(context.Context, int, int, plugins.ApprovalCheck) (*plugins.PluginPermissions, error)
}

type AdminPluginPermissions struct {
	InstallationID            ID                                  `json:"installation_id"`
	RequiredScopes            []string                            `json:"required_scopes"`
	OptionalScopes            []string                            `json:"optional_scopes"`
	ApprovedScopes            []string                            `json:"approved_scopes"`
	UnsupportedRequiredScopes []string                            `json:"unsupported_required_scopes"`
	UnsupportedOptionalScopes []string                            `json:"unsupported_optional_scopes"`
	Pending                   bool                                `json:"pending"`
	Revision                  int64                               `json:"revision"`
	ApprovedByUserID          *ID                                 `json:"approved_by_user_id" nullable:"true"`
	ApprovedAt                *Instant                            `json:"approved_at" nullable:"true"`
	CredentialAvailable       *bool                               `json:"credential_available,omitempty" nullable:"false" doc:"The approved credential is valid under an enabled administrator, independent of whether the plugin is enabled."`
	CredentialUsable          bool                                `json:"credential_usable"`
	PendingUpdate             *AdminPluginPendingPermissionUpdate `json:"pending_update,omitempty"`
	ScopeCatalog              []auth.APIKeyScope                  `json:"scope_catalog"`
}

type AdminPluginPendingPermissionUpdate struct {
	Version                   string   `json:"version"`
	Checksum                  string   `json:"checksum"`
	RequiredScopes            []string `json:"required_scopes"`
	OptionalScopes            []string `json:"optional_scopes"`
	ApprovedScopes            []string `json:"approved_scopes"`
	UnsupportedRequiredScopes []string `json:"unsupported_required_scopes"`
	UnsupportedOptionalScopes []string `json:"unsupported_optional_scopes"`
	Approved                  bool     `json:"approved"`
}

type AdminPluginPermissionsOutput struct {
	Status int
	ETag   string `header:"ETag"`
	Body   AdminPluginPermissions
}

type AdminPluginPermissionsInput struct {
	ID          ID     `path:"id" pattern:"^[1-9][0-9]*$"`
	IfMatch     string `header:"If-Match"`
	IfNoneMatch string `header:"If-None-Match"`
}

type AdminPluginPermissionApprovalInput struct {
	ID          ID     `path:"id" pattern:"^[1-9][0-9]*$"`
	IfMatch     string `header:"If-Match"`
	IfNoneMatch string `header:"If-None-Match"`
	RawBody     []byte
	Body        struct {
		Target         string   `json:"target" enum:"current,update" doc:"Approve the installed package or the exact pending update. Update approval takes effect only when that package activates."`
		OptionalScopes []string `json:"optional_scopes" maxItems:"128" doc:"The requested optional scopes to grant. All supported required scopes are included automatically."`
	}
}

type AdminPluginPermissionCapabilitiesOutput struct {
	Status       int
	ETag         string `header:"ETag"`
	CacheControl string `header:"Cache-Control"`
	Body         struct {
		Capability
		Available                   bool               `json:"available"`
		GuardedConfiguration        bool               `json:"guarded_configuration"`
		RequiredOptionalPermissions bool               `json:"required_optional_permissions"`
		HeldUpdates                 bool               `json:"held_updates"`
		ScopeCatalog                []auth.APIKeyScope `json:"scope_catalog"`
	}
}

func pluginPermissionCatalog() []auth.APIKeyScope {
	catalog := make([]auth.APIKeyScope, 0)
	for _, scope := range auth.APIKeyScopeCatalog() {
		if scope.Audience == auth.APIKeyScopeAudienceAdmin {
			catalog = append(catalog, scope)
		}
	}
	return catalog
}

func pluginPermissionsOutput(ctx context.Context, row *plugins.PluginPermissions) (*AdminPluginPermissionsOutput, EntityTag, error) {
	out := &AdminPluginPermissionsOutput{Body: AdminPluginPermissions{
		InstallationID: ID(strconv.Itoa(row.InstallationID)),
		RequiredScopes: nonNilPluginScopes(row.RequiredScopes), OptionalScopes: nonNilPluginScopes(row.OptionalScopes),
		ApprovedScopes:            nonNilPluginScopes(row.ApprovedScopes),
		UnsupportedRequiredScopes: nonNilPluginScopes(row.UnsupportedRequiredScopes),
		UnsupportedOptionalScopes: nonNilPluginScopes(row.UnsupportedOptionalScopes),
		Pending:                   row.Pending, Revision: row.Revision, CredentialUsable: row.CredentialUsable,
		CredentialAvailable: new(row.CredentialAvailable),
		ScopeCatalog:        pluginPermissionCatalog(),
	}}
	if row.ApprovedByUserID != nil {
		out.Body.ApprovedByUserID = new(ID(strconv.Itoa(*row.ApprovedByUserID)))
	}
	if row.ApprovedAt != nil {
		out.Body.ApprovedAt = new(NewInstant(*row.ApprovedAt))
	}
	if row.PendingUpdate != nil {
		candidate := row.PendingUpdate
		out.Body.PendingUpdate = &AdminPluginPendingPermissionUpdate{
			Version: candidate.Version, Checksum: candidate.Checksum, Approved: candidate.Approved,
			RequiredScopes:            nonNilPluginScopes(candidate.RequiredScopes),
			OptionalScopes:            nonNilPluginScopes(candidate.OptionalScopes),
			ApprovedScopes:            nonNilPluginScopes(candidate.ApprovedScopes),
			UnsupportedRequiredScopes: nonNilPluginScopes(candidate.UnsupportedRequiredScopes),
			UnsupportedOptionalScopes: nonNilPluginScopes(candidate.UnsupportedOptionalScopes),
		}
	}
	// The representation includes live credential usability and the scope catalog;
	// either can change independently of the grant row's revision.
	data, err := json.Marshal(out.Body)
	if err != nil {
		return nil, EntityTag{}, err
	}
	tag := RenderETag("admin-plugin-permissions:"+strconv.Itoa(claimsFrom(ctx).UserID)+":"+profileFrom(ctx)+":"+viewerScopeDigest(ctx), string(data), 1)
	out.ETag = tag.String()
	return out, tag, nil
}

func nonNilPluginScopes(scopes []string) []string {
	if scopes == nil {
		return []string{}
	}
	return scopes
}

func pluginPermissionsProblem(err error) error {
	var problem *Problem
	if errors.As(err, &problem) {
		return problem
	}
	switch {
	case errors.Is(err, plugins.ErrUnsupportedPermissions):
		return NewProblem(TypeConflict, "This plugin requires permissions this server does not support.")
	case errors.Is(err, plugins.ErrPermissionTarget), errors.Is(err, plugins.ErrInvalidPermissionSelection):
		return NewProblem(TypeValidationFailed, "Select only permissions requested by the reviewed plugin release.")
	case errors.Is(err, plugins.ErrBuiltinInstallationImmutable):
		return NewProblem(TypeConflict, "Built-in host providers do not have plugin permission grants.")
	default:
		return adminPluginMutationProblem(err)
	}
}

func pluginPermissionCheck(ctx context.Context, in AdminPluginPermissionsInput) plugins.ApprovalCheck {
	return func(current *plugins.PluginPermissions) error {
		_, tag, err := pluginPermissionsOutput(ctx, current)
		if err != nil {
			return err
		}
		if p := EvaluateGuardedPreconditions(in.IfMatch, in.IfNoneMatch, tag); p != nil {
			return p
		}
		return nil
	}
}

func registerAdminPluginPermissions(reg *Registry) {
	op := func(method, path, id, summary string) Operation {
		operation := Operation{Operation: humaOp(method, Prefix+"/admin/plugins/"+path, id, "admin-plugins", summary), Class: ClassActingAdmin, ServiceBacked: true, DemoRestricted: isMutatingMethod(method)}
		operation.Errors = []int{http.StatusConflict}
		if isMutatingMethod(method) {
			operation.Guarded = true
			operation.RetrySafety = RetrySafetyNonRetryable
		}
		return operation
	}
	Register(reg, op(http.MethodGet, "permissions/capabilities", "getAdminPluginPermissionCapabilities", "Discover manifest permission approval and held-update support."), func(_ context.Context, _ *CapabilityInput) (*AdminPluginPermissionCapabilitiesOutput, error) {
		out := new(AdminPluginPermissionCapabilitiesOutput)
		out.Body.Available = reg.deps.AdminPluginPermissions != nil
		out.Body.State = configuredEnabledCapabilityState(out.Body.Available, true)
		out.Body.GuardedConfiguration = out.Body.Available
		out.Body.RequiredOptionalPermissions = true
		out.Body.HeldUpdates = true
		out.Body.ScopeCatalog = pluginPermissionCatalog()
		return out, nil
	})
	get := op(http.MethodGet, "installations/{id}/permissions", "getAdminPluginPermissions", "Read requested and approved host API permissions, including the exact pending update and a validator for approval.")
	get.Conditional = true
	Register(reg, get, func(ctx context.Context, in *AdminPluginPermissionsInput) (*AdminPluginPermissionsOutput, error) {
		if reg.deps.AdminPluginPermissions == nil {
			return nil, unavailable("plugin permissions")
		}
		id, p := adminPluginInstallationID(in.ID)
		if p != nil {
			return nil, p
		}
		row, err := reg.deps.AdminPluginPermissions.Permissions(ctx, id)
		if err != nil {
			return nil, pluginPermissionsProblem(err)
		}
		out, tag, err := pluginPermissionsOutput(ctx, row)
		if err != nil {
			return nil, serviceProblem(err)
		}
		if matched, p := EvaluateReadPreconditions(in.IfMatch, in.IfNoneMatch, tag); p != nil {
			return nil, p
		} else if matched {
			return NotModified(out, tag), nil
		}
		return out, nil
	})
	Register(reg, op(http.MethodPut, "installations/{id}/permissions/approval", "approveAdminPluginPermissions", "Approve required and selected optional scopes for the current package or exact pending update. Update approval does not broaden the running package's access. Never automatically retry a lost response."), func(ctx context.Context, in *AdminPluginPermissionApprovalInput) (*AdminPluginPermissionsOutput, error) {
		if reg.deps.AdminPluginPermissions == nil {
			return nil, unavailable("plugin permissions")
		}
		if p := rejectNonNullableNulls(in.RawBody, nil); p != nil {
			return nil, p
		}
		id, p := adminPluginInstallationID(in.ID)
		if p != nil {
			return nil, p
		}
		row, err := reg.deps.AdminPluginPermissions.Approve(ctx, claimsFrom(ctx).UserID, id, in.Body.Target, in.Body.OptionalScopes, pluginPermissionCheck(ctx, AdminPluginPermissionsInput{ID: in.ID, IfMatch: in.IfMatch, IfNoneMatch: in.IfNoneMatch}))
		if err != nil {
			return nil, pluginPermissionsProblem(err)
		}
		out, _, err := pluginPermissionsOutput(ctx, row)
		return out, err
	})
	revoke := op(http.MethodDelete, "installations/{id}/permissions/approval", "revokeAdminPluginPermissions", "Revoke current and pending host API grants and invalidate their credentials. Never automatically retry a lost response.")
	revoke.DefaultStatus = http.StatusNoContent
	Register(reg, revoke, func(ctx context.Context, in *AdminPluginPermissionsInput) (*struct{}, error) {
		if reg.deps.AdminPluginPermissions == nil {
			return nil, unavailable("plugin permissions")
		}
		id, p := adminPluginInstallationID(in.ID)
		if p != nil {
			return nil, p
		}
		_, err := reg.deps.AdminPluginPermissions.Revoke(ctx, claimsFrom(ctx).UserID, id, pluginPermissionCheck(ctx, *in))
		if err != nil {
			return nil, pluginPermissionsProblem(err)
		}
		return nil, nil
	})
}
