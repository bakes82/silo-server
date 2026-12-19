import { useState } from "react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useT } from "@/i18n";
import { cn } from "@/lib/utils";

interface StreamPoolSimulatorDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  maxStreams: number;
  maxTranscodes: number;
  groupMaxStreams: number;
  groupMaxTranscodes: number;
  transcodeAllowed: boolean;
}

interface SimMember {
  id: string;
  name: string;
  direct: number;
  transcode: number;
}

const INITIAL_MEMBERS: SimMember[] = [
  { id: "alice", name: "Alice", direct: 0, transcode: 0 },
  { id: "bob", name: "Bob", direct: 0, transcode: 0 },
  { id: "carol", name: "Carol", direct: 0, transcode: 0 },
];

type DecisionState =
  | { kind: "idle" }
  | { kind: "allow"; text: string }
  | { kind: "deny"; text: string };

export function StreamPoolSimulatorDialog({
  open,
  onOpenChange,
  maxStreams,
  maxTranscodes,
  groupMaxStreams,
  groupMaxTranscodes,
  transcodeAllowed,
}: StreamPoolSimulatorDialogProps) {
  const t = useT();
  const [members, setMembers] = useState<SimMember[]>(INITIAL_MEMBERS);
  const [decision, setDecision] = useState<DecisionState>({ kind: "idle" });

  const totalStreams = members.reduce((sum, m) => sum + m.direct + m.transcode, 0);
  const totalTranscodes = members.reduce((sum, m) => sum + m.transcode, 0);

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

  function reset() {
    setMembers(INITIAL_MEMBERS);
    setDecision({ kind: "idle" });
  }

  function handleOpenChange(next: boolean) {
    if (!next) reset();
    onOpenChange(next);
  }

  function startStream(memberId: string, kind: "direct" | "transcode") {
    const member = members.find((m) => m.id === memberId);
    if (!member) return;

    const userStreams = member.direct + member.transcode;
    const userTranscodes = member.transcode;

    if (kind === "transcode" && !transcodeAllowed) {
      setDecision({
        kind: "deny",
        text: t("web.admin.access.groups.streams.simulator.deniedTranscodeDisabled", {
          member: member.name,
        }),
      });
      return;
    }
    if (maxStreams > 0 && userStreams >= maxStreams) {
      setDecision({
        kind: "deny",
        text: t("web.admin.access.groups.streams.simulator.deniedUserStreams", {
          member: member.name,
          used: userStreams,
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
    if (groupMaxStreams > 0 && totalStreams >= groupMaxStreams) {
      setDecision({
        kind: "deny",
        text: t("web.admin.access.groups.streams.simulator.deniedGroupStreams", {
          member: member.name,
          used: totalStreams,
          cap: groupMaxStreams,
        }),
      });
      return;
    }
    if (kind === "transcode" && groupMaxTranscodes > 0 && totalTranscodes >= groupMaxTranscodes) {
      setDecision({
        kind: "deny",
        text: t("web.admin.access.groups.streams.simulator.deniedGroupTranscodes", {
          member: member.name,
          used: totalTranscodes,
          cap: groupMaxTranscodes,
        }),
      });
      return;
    }

    setMembers((prev) =>
      prev.map((m) =>
        m.id === memberId
          ? {
              ...m,
              direct: kind === "direct" ? m.direct + 1 : m.direct,
              transcode: kind === "transcode" ? m.transcode + 1 : m.transcode,
            }
          : m,
      ),
    );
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

  function stopStream(memberId: string) {
    const member = members.find((m) => m.id === memberId);
    if (!member || member.direct + member.transcode === 0) return;
    setMembers((prev) =>
      prev.map((m) => {
        if (m.id !== memberId) return m;
        if (m.transcode > 0) return { ...m, transcode: m.transcode - 1 };
        if (m.direct > 0) return { ...m, direct: m.direct - 1 };
        return m;
      }),
    );
    setDecision({
      kind: "allow",
      text: t("web.admin.access.groups.streams.simulator.stopped", { member: member.name }),
    });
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
            <p className="text-muted-foreground text-xs">
              {t("web.admin.access.groups.streams.simulator.accountCap", {
                streams: formatCap(maxStreams),
                transcodes: formatCap(maxTranscodes),
              })}
            </p>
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
              const active = member.direct + member.transcode;
              return (
                <div
                  key={member.id}
                  className="border-border flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-medium">{member.name}</div>
                    <div className="text-muted-foreground text-xs">
                      {t("web.admin.access.groups.streams.simulator.activeSummary", {
                        active,
                        transcodes: member.transcode,
                      })}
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
                      disabled={active === 0}
                      onClick={() => stopStream(member.id)}
                    >
                      {t("web.admin.access.groups.streams.simulator.stop")}
                    </Button>
                  </div>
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
