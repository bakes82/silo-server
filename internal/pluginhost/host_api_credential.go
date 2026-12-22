package pluginhost

import (
	"context"
	"errors"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var ErrHostAPINotGranted = errors.New("no approved host API credential")

type HostAPICredential struct {
	Token  string
	Scopes []string
}
type HostAPICredentialSource interface {
	HostAPICredential(context.Context, int, string, int64) (HostAPICredential, error)
}

// GetHostAPICredential binds authority to the host-stamped installation and
// package generation. A stale process cannot fetch its replacement's token.
func (s *RuntimeHostServer) GetHostAPICredential(ctx context.Context, _ *pluginv1.GetHostAPICredentialRequest) (*pluginv1.GetHostAPICredentialResponse, error) {
	if s.hostAPICredentials == nil {
		return nil, status.Error(codes.Unimplemented, "this host does not issue host API credentials")
	}
	if s.hostAPIInstallationID <= 0 {
		return nil, status.Error(codes.FailedPrecondition, "process is not bound to an installed plugin")
	}
	credential, err := s.hostAPICredentials.HostAPICredential(ctx, s.hostAPIInstallationID, s.installationPath, s.runtimeGeneration)
	if errors.Is(err, ErrHostAPINotGranted) {
		return nil, status.Error(codes.FailedPrecondition, "plugin host API permissions have not been granted")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, "plugin host API credential unavailable")
	}
	resp := &pluginv1.GetHostAPICredentialResponse{Token: credential.Token, Scopes: credential.Scopes}
	if s.hostInfo != nil {
		info, infoErr := s.hostInfo(ctx)
		if infoErr != nil {
			return nil, status.Error(codes.Unavailable, "host API address unavailable")
		}
		resp.BaseUrl = internalBaseURL(info)
	}
	return resp, nil
}

func internalBaseURL(info HostInfo) string {
	for _, listener := range info.Listeners {
		if listener.Name == ListenerAPI && listener.Address != "" {
			return "http://" + listener.Address
		}
	}
	return ""
}
