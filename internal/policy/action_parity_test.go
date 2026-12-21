package policy_test

import (
	"context"
	"testing"
	"time"

	"github.com/Silo-Server/silo-server/internal/access"
	"github.com/Silo-Server/silo-server/internal/config"
	"github.com/Silo-Server/silo-server/internal/downloads"
	"github.com/Silo-Server/silo-server/internal/playback"
	"github.com/Silo-Server/silo-server/internal/policy"
)

func TestActionParityDownloads(t *testing.T) {
	pdp := newActionParityPDP(t)
	ctx := context.Background()
	resolver := downloads.DownloadQualityResolver{}

	for _, downloadsEnabled := range []bool{false, true} {
		for _, transcodeEnabled := range []bool{false, true} {
			for _, downloadAllowed := range []bool{false, true} {
				for _, downloadTranscodeAllowed := range []bool{false, true} {
					for _, artifactsAvailable := range []bool{false, true} {
						cfg := config.DownloadConfig{
							Enabled:          downloadsEnabled,
							TranscodeEnabled: transcodeEnabled,
						}
						user := &downloads.PolicyUser{
							ID: 42,
							Policy: access.EffectiveUserPolicy{
								DownloadAllowed:          downloadAllowed,
								DownloadTranscodeAllowed: downloadTranscodeAllowed,
							},
						}
						presets := resolver.PresetsFor(user, cfg, artifactsAvailable)
						input := policy.ActionInput{
							SchemaVersion:            1,
							UserID:                   user.ID,
							DownloadAllowed:          user.Policy.DownloadAllowed,
							DownloadTranscodeAllowed: user.Policy.DownloadTranscodeAllowed,
							DownloadsEnabled:         cfg.Enabled,
							TranscodeEnabled:         cfg.TranscodeEnabled,
							ArtifactsAvailable:       artifactsAvailable,
						}

						downloadInput := input
						downloadInput.Action = policy.ActionDownload
						downloadDecision, _, err := pdp.CheckAction(ctx, downloadInput)
						if err != nil {
							t.Fatalf("CheckAction(download) error: %v", err)
						}
						if got, want := downloadDecision.Allowed, len(presets) > 0; got != want {
							t.Fatalf("download allowed = %v, want %v for cfg=%+v user=%+v artifacts=%v presets=%v",
								got, want, cfg, user, artifactsAvailable, presets)
						}

						transcodeInput := input
						transcodeInput.Action = policy.ActionDownloadTranscode
						transcodeDecision, _, err := pdp.CheckAction(ctx, transcodeInput)
						if err != nil {
							t.Fatalf("CheckAction(download_transcode) error: %v", err)
						}
						if got, want := transcodeDecision.Allowed, len(presets) > 1; got != want {
							t.Fatalf("download_transcode allowed = %v, want %v for cfg=%+v user=%+v artifacts=%v presets=%v",
								got, want, cfg, user, artifactsAvailable, presets)
						}
					}
				}
			}
		}
	}
}

func TestActionParityPlaybackAdmission(t *testing.T) {
	pdp := newActionParityPDP(t)
	ctx := context.Background()

	for _, maxStreams := range []int{0, 1, 2} {
		for _, maxTranscodes := range []int{0, 1, 2} {
			for _, activeStreams := range []int{0, 1, 2} {
				for _, activeTranscodes := range []int{0, 1, 2} {
					for _, groupMaxStreams := range []int{0, 2} {
						for _, groupActiveStreams := range []int{0, 2} {
							for _, groupMaxTranscodes := range []int{0, 1} {
								for _, groupActiveTranscodes := range []int{0, 1} {
									for _, parentMaxStreams := range []int{0, 3} {
										for _, parentActiveStreams := range []int{0, 3} {
											for _, parentMaxTranscodes := range []int{0, 2} {
												for _, parentActiveTranscodes := range []int{0, 2} {
													for _, requested := range []string{policy.RequestedActionDirectPlay, policy.RequestedActionTranscode} {
														limits := playback.SessionLimits{
															MaxStreams:               maxStreams,
															MaxTranscodes:            maxTranscodes,
															GroupMaxStreams:          groupMaxStreams,
															GroupMaxTranscodes:       groupMaxTranscodes,
															ParentGroupMaxStreams:    parentMaxStreams,
															ParentGroupMaxTranscodes: parentMaxTranscodes,
														}
														input := policy.ActionInput{
															SchemaVersion:                      1,
															Action:                             policy.ActionPlaybackAdmission,
															UserID:                             42,
															MaxStreams:                         limits.MaxStreams,
															MaxTranscodes:                      limits.MaxTranscodes,
															GroupMaxStreams:                    limits.GroupMaxStreams,
															GroupMaxTranscodes:                 limits.GroupMaxTranscodes,
															ParentGroupMaxStreams:              limits.ParentGroupMaxStreams,
															ParentGroupMaxTranscodes:           limits.ParentGroupMaxTranscodes,
															TranscodeAllowed:                   true,
															CurrentActiveStreams:               activeStreams,
															CurrentActiveTranscodes:            activeTranscodes,
															CurrentGroupActiveStreams:          groupActiveStreams,
															CurrentGroupActiveTranscodes:       groupActiveTranscodes,
															CurrentParentGroupActiveStreams:    parentActiveStreams,
															CurrentParentGroupActiveTranscodes: parentActiveTranscodes,
															RequestedAction:                    requested,
														}
														decision, _, err := pdp.CheckAction(ctx, input)
														if err != nil {
															t.Fatalf("CheckAction(playback_admission) error: %v", err)
														}
														want := legacyAdmissionAllowed(limits, activeStreams, activeTranscodes, groupActiveStreams, groupActiveTranscodes, parentActiveStreams, parentActiveTranscodes, requested)
														if decision.Allowed != want {
															t.Fatalf("playback allowed = %v, want %v for limits=%+v streams=%d transcodes=%d groupStreams=%d groupTranscodes=%d parentStreams=%d parentTranscodes=%d requested=%s reason=%q",
																decision.Allowed, want, limits, activeStreams, activeTranscodes, groupActiveStreams, groupActiveTranscodes, parentActiveStreams, parentActiveTranscodes, requested, decision.Reason)
														}
													}
												}
											}
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
}

func legacyAdmissionAllowed(limits playback.SessionLimits, activeStreams, activeTranscodes, groupActiveStreams, groupActiveTranscodes, parentActiveStreams, parentActiveTranscodes int, requested string) bool {
	if limits.MaxStreams > 0 && activeStreams >= limits.MaxStreams {
		return false
	}
	if requested == policy.RequestedActionTranscode && limits.MaxTranscodes > 0 && activeTranscodes >= limits.MaxTranscodes {
		return false
	}
	if limits.GroupMaxStreams > 0 && groupActiveStreams >= limits.GroupMaxStreams {
		return false
	}
	if requested == policy.RequestedActionTranscode && limits.GroupMaxTranscodes > 0 && groupActiveTranscodes >= limits.GroupMaxTranscodes {
		return false
	}
	if limits.ParentGroupMaxStreams > 0 && parentActiveStreams >= limits.ParentGroupMaxStreams {
		return false
	}
	if requested == policy.RequestedActionTranscode && limits.ParentGroupMaxTranscodes > 0 && parentActiveTranscodes >= limits.ParentGroupMaxTranscodes {
		return false
	}
	return true
}

func newActionParityPDP(t *testing.T) *policy.PDP {
	t.Helper()
	engine, err := policy.NewEngine(context.Background(), policy.WithEvalTimeout(time.Minute))
	if err != nil {
		t.Fatalf("NewEngine() error: %v", err)
	}
	return policy.NewPDP(engine)
}
