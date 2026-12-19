import { AlertTriangle, Play } from "lucide-react";

import type { GroupEvictionPolicy } from "@/api/types";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useT } from "@/i18n";
import { TOUCH_TARGETS } from "@/lib/touchTargets";

import { LimitField, ToggleRow } from "./AccessGroupFields";

interface AccessGroupStreamsSectionProps {
  maxStreams: number;
  maxTranscodes: number;
  groupMaxStreams: number;
  groupMaxTranscodes: number;
  streamPriority: number;
  groupEvictionPolicy: GroupEvictionPolicy;
  groupEvictPausedFirst: boolean;
  videoTranscodeAllowed: boolean;
  audioTranscodeAllowed: boolean;
  streamsExceedGroup: boolean;
  transcodesExceedGroup: boolean;
  onMaxStreamsChange: (value: number) => void;
  onMaxTranscodesChange: (value: number) => void;
  onGroupMaxStreamsChange: (value: number) => void;
  onGroupMaxTranscodesChange: (value: number) => void;
  onStreamPriorityChange: (value: number) => void;
  onGroupEvictionPolicyChange: (value: GroupEvictionPolicy) => void;
  onGroupEvictPausedFirstChange: (value: boolean) => void;
  onVideoTranscodeAllowedChange: (value: boolean) => void;
  onAudioTranscodeAllowedChange: (value: boolean) => void;
  onOpenSimulator: () => void;
}

export function AccessGroupStreamsSection({
  maxStreams,
  maxTranscodes,
  groupMaxStreams,
  groupMaxTranscodes,
  streamPriority,
  groupEvictionPolicy,
  groupEvictPausedFirst,
  videoTranscodeAllowed,
  audioTranscodeAllowed,
  streamsExceedGroup,
  transcodesExceedGroup,
  onMaxStreamsChange,
  onMaxTranscodesChange,
  onGroupMaxStreamsChange,
  onGroupMaxTranscodesChange,
  onStreamPriorityChange,
  onGroupEvictionPolicyChange,
  onGroupEvictPausedFirstChange,
  onVideoTranscodeAllowedChange,
  onAudioTranscodeAllowedChange,
  onOpenSimulator,
}: AccessGroupStreamsSectionProps) {
  const t = useT();
  const streamPoolsValid = !streamsExceedGroup && !transcodesExceedGroup;

  return (
    <section className="surface-panel space-y-4 rounded-2xl border-0 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">{t("web.admin.access.groups.streams.heading")}</h2>
        <Button type="button" variant="outline" size="sm" onClick={onOpenSimulator}>
          <Play className="size-3.5" aria-hidden="true" />
          {t("web.admin.access.groups.streams.simulate")}
        </Button>
      </div>
      <div className="space-y-2">
        <div className="grid gap-4 sm:grid-cols-2">
          <LimitField
            id="group-streams"
            label={t("web.admin.access.groups.streams.max")}
            hint={t("web.admin.access.groups.streams.zeroUnlimited")}
            value={maxStreams}
            onChange={onMaxStreamsChange}
            max={groupMaxStreams > 0 ? groupMaxStreams : undefined}
            invalid={streamsExceedGroup}
          />
          <LimitField
            id="group-transcodes"
            label={t("web.admin.access.groups.streams.maxTranscodes")}
            hint={t("web.admin.access.groups.streams.zeroUnlimited")}
            value={maxTranscodes}
            onChange={onMaxTranscodesChange}
            max={groupMaxTranscodes > 0 ? groupMaxTranscodes : undefined}
            invalid={transcodesExceedGroup}
          />
        </div>
        <p className="text-muted-foreground text-xs">
          {t("web.admin.access.groups.streams.perAccountHelp")}
        </p>
      </div>
      <div className="border-border/60 space-y-2 border-t pt-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <LimitField
            id="group-pool-streams"
            label={t("web.admin.access.groups.streams.groupMax")}
            hint={t("web.admin.access.groups.streams.zeroUnlimited")}
            value={groupMaxStreams}
            onChange={onGroupMaxStreamsChange}
            invalid={streamsExceedGroup}
          />
          <LimitField
            id="group-pool-transcodes"
            label={t("web.admin.access.groups.streams.groupMaxTranscodes")}
            hint={t("web.admin.access.groups.streams.zeroUnlimited")}
            value={groupMaxTranscodes}
            onChange={onGroupMaxTranscodesChange}
            invalid={transcodesExceedGroup}
          />
        </div>
        <p className="text-muted-foreground text-xs">
          {t("web.admin.access.groups.streams.groupPoolHelp")}
        </p>
      </div>
      {!streamPoolsValid && (
        <div
          role="alert"
          className="border-destructive/40 bg-destructive/10 text-destructive flex flex-wrap items-center justify-between gap-3 rounded-lg border px-3 py-2.5 text-xs"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
            <div className="space-y-1">
              {streamsExceedGroup && (
                <p>
                  {t("web.admin.access.groups.streams.maxExceedsGroup", {
                    max: maxStreams,
                    group: groupMaxStreams,
                  })}
                </p>
              )}
              {transcodesExceedGroup && (
                <p>
                  {t("web.admin.access.groups.streams.maxTranscodesExceedsGroup", {
                    max: maxTranscodes,
                    group: groupMaxTranscodes,
                  })}
                </p>
              )}
            </div>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              if (streamsExceedGroup) onMaxStreamsChange(groupMaxStreams);
              if (transcodesExceedGroup) onMaxTranscodesChange(groupMaxTranscodes);
            }}
          >
            {t("web.admin.access.groups.streams.matchGroupLimit")}
          </Button>
        </div>
      )}
      <div className="border-border/60 space-y-3 border-t pt-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <LimitField
            id="group-stream-priority"
            label={t("web.admin.access.groups.streams.priority")}
            hint={t("web.admin.access.groups.streams.priorityHint")}
            value={streamPriority}
            onChange={onStreamPriorityChange}
          />
          <div className="space-y-2">
            <Label htmlFor="group-eviction-policy">
              {t("web.admin.access.groups.streams.evictionPolicy")}
            </Label>
            <Select
              value={groupEvictionPolicy}
              onValueChange={(value) => onGroupEvictionPolicyChange(value as GroupEvictionPolicy)}
            >
              <SelectTrigger id="group-eviction-policy" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent className={TOUCH_TARGETS}>
                <SelectItem value="none">
                  {t("web.admin.access.groups.streams.evictionNone")}
                </SelectItem>
                <SelectItem value="longest_remaining">
                  {t("web.admin.access.groups.streams.evictionLongestRemaining")}
                </SelectItem>
                <SelectItem value="shortest_remaining">
                  {t("web.admin.access.groups.streams.evictionShortestRemaining")}
                </SelectItem>
                <SelectItem value="newest_started">
                  {t("web.admin.access.groups.streams.evictionNewestStarted")}
                </SelectItem>
                <SelectItem value="oldest_started">
                  {t("web.admin.access.groups.streams.evictionOldestStarted")}
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>
        <p className="text-muted-foreground text-xs">
          {t("web.admin.access.groups.streams.priorityHelp")}
        </p>
        {groupEvictionPolicy !== "none" && (
          <ToggleRow
            label={t("web.admin.access.groups.streams.evictPausedFirst")}
            description={t("web.admin.access.groups.streams.evictPausedFirstDescription")}
            checked={groupEvictPausedFirst}
            onCheckedChange={onGroupEvictPausedFirstChange}
          />
        )}
      </div>
      <ToggleRow
        label={t("web.admin.access.groups.streams.videoTranscode")}
        description={t("web.admin.access.groups.streams.videoTranscodeDescription")}
        checked={videoTranscodeAllowed}
        onCheckedChange={onVideoTranscodeAllowedChange}
      />
      <ToggleRow
        label={t("web.admin.access.groups.streams.audioTranscode")}
        description={t("web.admin.access.groups.streams.audioTranscodeDescription")}
        checked={audioTranscodeAllowed}
        onCheckedChange={onAudioTranscodeAllowedChange}
      />
    </section>
  );
}
