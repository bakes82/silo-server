import { useState } from "react";

import type { GroupEvictionPolicy } from "@/api/types";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useT } from "@/i18n";
import { cn } from "@/lib/utils";

interface StreamPoolSimulatorDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  maxStreams: number;
  maxTranscodes: number;
  groupMaxStreams: number;
  groupMaxTranscodes: number;
  streamPriority?: number;
  groupEvictionPolicy?: GroupEvictionPolicy;
  groupEvictPausedFirst?: boolean;
  parentGroupName?: string;
  parentGroupMaxStreams?: number;
  parentGroupMaxTranscodes?: number;
  transcodeAllowed: boolean;
}

interface SimMember {
  id: string;
  name: string;
  priority: number;
}

interface SimStream {
  id: number;
  memberId: string;
  kind: "direct" | "transcode";
  remainingMin: number;
  startedOrder: number;
  paused: boolean;
}

const SAMPLE_REMAINING = [95, 42, 118, 18, 67, 84];

function initialMembers(basePriority: number, evictionPolicy: GroupEvictionPolicy): SimMember[] {
  const base = Math.max(0, basePriority);
  const vipPriority = evictionPolicy === "none" ? base : base + 10;
  return [
    { id: "alice", name: "Alice", priority: base },
    { id: "bob", name: "Bob", priority: base },
    { id: "carol", name: "Carol", priority: vipPriority },
  ];
}

type DecisionState =
  | { kind: "idle" }
  | { kind: "allow"; text: string }
  | { kind: "evict"; text: string }
  | { kind: "deny"; text: string };

function pickVictim(
  streams: SimStream[],
  members: SimMember[],
  incomingPriority: number,
  requiresTranscode: boolean,
  policy: GroupEvictionPolicy,
  pausedFirst: boolean,
): SimStream | null {
  if (policy === "none") return null;
  const priorityOf = (memberId: string) => members.find((m) => m.id === memberId)?.priority ?? 0;

  const eligible = streams.filter((s) => {
    if (priorityOf(s.memberId) >= incomingPriority) return false;
    if (requiresTranscode && s.kind !== "transcode") return false;
    return true;
  });
  if (eligible.length === 0) return null;

  eligible.sort((a, b) => {
    const pa = priorityOf(a.memberId);
    const pb = priorityOf(b.memberId);
    if (pa !== pb) return pa - pb;
    if (pausedFirst && a.paused !== b.paused) return a.paused ? -1 : 1;
    switch (policy) {
      case "longest_remaining":
        if (a.remainingMin !== b.remainingMin) return b.remainingMin - a.remainingMin;
        return a.startedOrder - b.startedOrder;
      case "shortest_remaining":
        if (a.remainingMin !== b.remainingMin) return a.remainingMin - b.remainingMin;
        return a.startedOrder - b.startedOrder;
      case "newest_started":
        return b.startedOrder - a.startedOrder;
      case "oldest_started":
        return a.startedOrder - b.startedOrder;
      default:
        return a.startedOrder - b.startedOrder;
    }
  });
  return eligible[0] ?? null;
}

export function StreamPoolSimulatorDialog({
  open,
  onOpenChange,
  maxStreams,
  maxTranscodes,
  groupMaxStreams,
  groupMaxTranscodes,
  streamPriority = 0,
  groupEvictionPolicy = "none",
  groupEvictPausedFirst = true,
  parentGroupName,
  parentGroupMaxStreams = 0,
  parentGroupMaxTranscodes = 0,
  transcodeAllowed,
}: StreamPoolSimulatorDialogProps) {
  const t = useT();
  const [members, setMembers] = useState<SimMember[]>(() =>
    initialMembers(streamPriority, groupEvictionPolicy),
  );
  const [streams, setStreams] = useState<SimStream[]>([]);
  const [nextId, setNextId] = useState(1);
  const [decision, setDecision] = useState<DecisionState>({ kind: "idle" });

  const totalStreams = streams.length;
  const totalTranscodes = streams.filter((s) => s.kind === "transcode").length;

  function formatCap(value: number) {
    return value > 0 ? String(value) : t("web.admin.access.groups.streams.simulator.unlimited");
  }

  function formatMeter(used: number, cap: number) {
    return `${used} / ${formatCap(cap)}`;
  }

  function meterPercent(used: number, cap: number) {
    if (cap <= 0) return Math.min(used * 15, 100);
    return Math.min((used / cap) * 100, 100);
  }

  function evictionModeLabel(policy: GroupEvictionPolicy) {
    switch (policy) {
      case "longest_remaining":
        return t("web.admin.access.groups.streams.evictionLongestRemaining");
      case "shortest_remaining":
        return t("web.admin.access.groups.streams.evictionShortestRemaining");
      case "newest_started":
        return t("web.admin.access.groups.streams.evictionNewestStarted");
      case "oldest_started":
        return t("web.admin.access.groups.streams.evictionOldestStarted");
      default:
        return t("web.admin.access.groups.streams.evictionNone");
    }
  }

  function reset() {
    setMembers(initialMembers(streamPriority, groupEvictionPolicy));
    setStreams([]);
    setNextId(1);
    setDecision({ kind: "idle" });
  }

  function handleOpenChange(next: boolean) {
    if (!next) {
      reset();
    } else {
      setMembers(initialMembers(streamPriority, groupEvictionPolicy));
      setStreams([]);
      setNextId(1);
      setDecision({ kind: "idle" });
    }
    onOpenChange(next);
  }

  function effectiveStreamCap() {
    if (groupMaxStreams > 0 && parentGroupMaxStreams > 0)
      return Math.min(groupMaxStreams, parentGroupMaxStreams);
    return groupMaxStreams > 0 ? groupMaxStreams : parentGroupMaxStreams;
  }

  function effectiveTranscodeCap() {
    if (groupMaxTranscodes > 0 && parentGroupMaxTranscodes > 0)
      return Math.min(groupMaxTranscodes, parentGroupMaxTranscodes);
    return groupMaxTranscodes > 0 ? groupMaxTranscodes : parentGroupMaxTranscodes;
  }

  function startStream(memberId: string, kind: "direct" | "transcode") {
    const member = members.find((m) => m.id === memberId);
    if (!member) return;

    const userStreams = streams.filter((s) => s.memberId === memberId);
    const userTranscodes = userStreams.filter((s) => s.kind === "transcode").length;

    if (kind === "transcode" && !transcodeAllowed) {
      setDecision({
        kind: "deny",
        text: t("web.admin.access.groups.streams.simulator.deniedTranscodeDisabled", {
          member: member.name,
        }),
      });
      return;
    }
    if (maxStreams > 0 && userStreams.length >= maxStreams) {
      setDecision({
        kind: "deny",
        text: t("web.admin.access.groups.streams.simulator.deniedUserStreams", {
          member: member.name,
          used: userStreams.length,
          cap: maxStreams,
        }),
      });
      return;
    }
    if (kind === "transcode" && maxTranscodes > 0 && userTranscodes >= maxTranscodes) {
      setDecision({
        kind: "deny",
        text: t("web.admin.access.groups.streams.simulator.deniedUserTranscodes", {
          member: member.name,
          used: userTranscodes,
          cap: maxTranscodes,
        }),
      });
      return;
    }

    const streamCap = effectiveStreamCap();
    const transcodeCap = effectiveTranscodeCap();
    const streamPoolFull = streamCap > 0 && totalStreams >= streamCap;
    const transcodePoolFull =
      kind === "transcode" && transcodeCap > 0 && totalTranscodes >= transcodeCap;

    let victim: SimStream | null = null;
    if (streamPoolFull || transcodePoolFull) {
      if (groupEvictionPolicy === "none") {
        setDecision({
          kind: "deny",
          text: transcodePoolFull
            ? t("web.admin.access.groups.streams.simulator.deniedGroupTranscodes", {
                member: member.name,
                used: totalTranscodes,
                cap: transcodeCap,
              })
            : t("web.admin.access.groups.streams.simulator.deniedGroupStreams", {
                member: member.name,
                used: totalStreams,
                cap: streamCap,
              }),
        });
        return;
      }
      victim = pickVictim(
        streams,
        members,
        member.priority,
        transcodePoolFull,
        groupEvictionPolicy,
        groupEvictPausedFirst,
      );
      if (!victim) {
        setDecision({
          kind: "deny",
          text: transcodePoolFull
            ? t("web.admin.access.groups.streams.simulator.deniedNoLowerPriorityTranscode", {
                member: member.name,
                priority: member.priority,
              })
            : t("web.admin.access.groups.streams.simulator.deniedNoLowerPriority", {
                member: member.name,
                priority: member.priority,
              }),
        });
        return;
      }
    }

    const created: SimStream = {
      id: nextId,
      memberId,
      kind,
      remainingMin: SAMPLE_REMAINING[(nextId - 1) % SAMPLE_REMAINING.length] ?? 60,
      startedOrder: nextId,
      paused: false,
    };
    setNextId((prev) => prev + 1);
    setStreams((prev) => [...(victim ? prev.filter((s) => s.id !== victim.id) : prev), created]);

    if (victim) {
      const victimMember = members.find((m) => m.id === victim.memberId);
      const streamLabel = t(
        victim.kind === "transcode"
          ? "web.admin.access.groups.streams.simulator.streamChipTranscode"
          : "web.admin.access.groups.streams.simulator.streamChipDirect",
        { minutes: victim.remainingMin },
      );
      setDecision({
        kind: "evict",
        text: t(
          kind === "transcode"
            ? "web.admin.access.groups.streams.simulator.evictedTranscode"
            : "web.admin.access.groups.streams.simulator.evictedDirect",
          {
            victim: victimMember?.name ?? victim.memberId,
            stream: streamLabel,
            victim_priority: victimMember?.priority ?? 0,
            member: member.name,
            member_priority: member.priority,
          },
        ),
      });
      return;
    }

    setDecision({
      kind: "allow",
      text: t(
        kind === "transcode"
          ? "web.admin.access.groups.streams.simulator.allowedTranscode"
          : "web.admin.access.groups.streams.simulator.allowedDirect",
        { member: member.name },
      ),
    });
  }

  function stopMemberStream(memberId: string) {
    const member = members.find((m) => m.id === memberId);
    const owned = streams.filter((s) => s.memberId === memberId);
    if (!member || owned.length === 0) return;
    const toRemove = owned.find((s) => s.kind === "transcode") ?? owned[owned.length - 1]!;
    setStreams((prev) => prev.filter((s) => s.id !== toRemove.id));
    setDecision({
      kind: "allow",
      text: t("web.admin.access.groups.streams.simulator.stopped", { member: member.name }),
    });
  }

  function toggleStreamPaused(streamId: number) {
    setStreams((prev) => prev.map((s) => (s.id === streamId ? { ...s, paused: !s.paused } : s)));
  }

  function setMemberPriority(memberId: string, raw: string) {
    const parsed = Number.parseInt(raw, 10);
    const priority = Number.isNaN(parsed) || parsed < 0 ? 0 : parsed;
    setMembers((prev) => prev.map((m) => (m.id === memberId ? { ...m, priority } : m)));
  }

  const streamFull = groupMaxStreams > 0 && totalStreams >= groupMaxStreams;
  const transcodeFull = groupMaxTranscodes > 0 && totalTranscodes >= groupMaxTranscodes;

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{t("web.admin.access.groups.streams.simulator.title")}</DialogTitle>
          <DialogDescription>
            {t("web.admin.access.groups.streams.simulator.description")}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="border-border bg-muted/40 space-y-3 rounded-lg border p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <p className="text-muted-foreground">
                {t("web.admin.access.groups.streams.simulator.accountCap", {
                  streams: formatCap(maxStreams),
                  transcodes: formatCap(maxTranscodes),
                })}
              </p>
              <span className="text-muted-foreground">
                {t("web.admin.access.groups.streams.simulator.evictionMode", {
                  mode: evictionModeLabel(groupEvictionPolicy),
                })}
              </span>
            </div>
            {parentGroupName && (parentGroupMaxStreams > 0 || parentGroupMaxTranscodes > 0) && (
              <p className="text-muted-foreground text-xs">
                {t("web.admin.access.groups.streams.simulator.parentPoolBanner", {
                  parent: parentGroupName,
                  used: totalStreams,
                  cap: formatCap(parentGroupMaxStreams),
                  transcodes_used: totalTranscodes,
                  transcodes_cap: formatCap(parentGroupMaxTranscodes),
                })}
              </p>
            )}
            <div className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium">
                  {t("web.admin.access.groups.streams.simulator.groupStreamsMeter")}
                </span>
                <span className="text-muted-foreground">
                  {formatMeter(totalStreams, groupMaxStreams)}
                </span>
              </div>
              <div className="bg-muted h-2 w-full overflow-hidden rounded-full">
                <div
                  className={cn(
                    "h-full rounded-full transition-all",
                    streamFull ? "bg-destructive" : "bg-primary",
                  )}
                  style={{ width: `${meterPercent(totalStreams, groupMaxStreams)}%` }}
                />
              </div>
            </div>
            <div className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium">
                  {t("web.admin.access.groups.streams.simulator.groupTranscodesMeter")}
                </span>
                <span className="text-muted-foreground">
                  {formatMeter(totalTranscodes, groupMaxTranscodes)}
                </span>
              </div>
              <div className="bg-muted h-2 w-full overflow-hidden rounded-full">
                <div
                  className={cn(
                    "h-full rounded-full transition-all",
                    transcodeFull ? "bg-destructive" : "bg-primary",
                  )}
                  style={{ width: `${meterPercent(totalTranscodes, groupMaxTranscodes)}%` }}
                />
              </div>
            </div>
          </div>

          <div
            role="status"
            className={cn(
              "rounded-lg border px-3 py-2.5 text-xs",
              decision.kind === "allow" && "border-border bg-muted/50 text-foreground",
              decision.kind === "evict" && "text-foreground border-amber-500/40 bg-amber-500/10",
              decision.kind === "deny" &&
                "border-destructive/40 bg-destructive/10 text-destructive",
              decision.kind === "idle" && "border-border text-muted-foreground",
            )}
          >
            {decision.kind === "idle"
              ? t("web.admin.access.groups.streams.simulator.idlePrompt")
              : decision.text}
          </div>

          <div className="space-y-2">
            {members.map((member) => {
              const memberStreams = streams.filter((s) => s.memberId === member.id);
              const memberTranscodes = memberStreams.filter((s) => s.kind === "transcode").length;
              return (
                <div
                  key={member.id}
                  className="border-border space-y-2 rounded-lg border px-3 py-2.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-3">
                      <div className="min-w-0">
                        <div className="text-sm font-medium">{member.name}</div>
                        <div className="text-muted-foreground text-xs">
                          {t("web.admin.access.groups.streams.simulator.activeSummary", {
                            active: memberStreams.length,
                            transcodes: memberTranscodes,
                          })}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <span className="text-muted-foreground text-xs">
                          {t("web.admin.access.groups.streams.simulator.priorityLabel")}
                        </span>
                        <Input
                          type="number"
                          inputMode="numeric"
                          min={0}
                          step={10}
                          aria-label={t("web.admin.access.groups.streams.simulator.priorityAria", {
                            member: member.name,
                          })}
                          value={member.priority}
                          onChange={(event) => setMemberPriority(member.id, event.target.value)}
                          className="h-7 w-16 px-2 text-xs"
                        />
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        onClick={() => startStream(member.id, "direct")}
                      >
                        {t("web.admin.access.groups.streams.simulator.addDirect")}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => startStream(member.id, "transcode")}
                      >
                        {t("web.admin.access.groups.streams.simulator.addTranscode")}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={memberStreams.length === 0}
                        onClick={() => stopMemberStream(member.id)}
                      >
                        {t("web.admin.access.groups.streams.simulator.stop")}
                      </Button>
                    </div>
                  </div>
                  {memberStreams.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {memberStreams.map((stream) => (
                        <button
                          key={stream.id}
                          type="button"
                          onClick={() => toggleStreamPaused(stream.id)}
                          className={cn(
                            "border-border hover:bg-muted/70 inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[0.6875rem] transition-colors",
                            stream.paused && "border-amber-500/40 bg-amber-500/10",
                          )}
                        >
                          <span>
                            {t(
                              stream.kind === "transcode"
                                ? "web.admin.access.groups.streams.simulator.streamChipTranscode"
                                : "web.admin.access.groups.streams.simulator.streamChipDirect",
                              { minutes: stream.remainingMin },
                            )}
                          </span>
                          <span className="text-muted-foreground">
                            {stream.paused
                              ? t("web.admin.access.groups.streams.simulator.pausedBadge")
                              : t("web.admin.access.groups.streams.simulator.togglePause")}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={reset} disabled={totalStreams === 0}>
            {t("web.admin.access.groups.streams.simulator.reset")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
