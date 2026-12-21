import type { AccessGroup } from "@/api/types";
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

const TOP_LEVEL_VALUE = "__none__";

interface AccessGroupParentSectionProps {
  groupId: number;
  isDefault: boolean;
  parentGroupId: number | null;
  allGroups: AccessGroup[];
  onParentGroupIdChange: (value: number | null) => void;
}

export function AccessGroupParentSection({
  groupId,
  isDefault,
  parentGroupId,
  allGroups,
  onParentGroupIdChange,
}: AccessGroupParentSectionProps) {
  const t = useT();
  const hasChildren = allGroups.some((candidate) => candidate.parent_group_id === groupId);
  const candidates = allGroups.filter(
    (candidate) => candidate.id !== groupId && candidate.parent_group_id === null,
  );
  const selectedParent =
    parentGroupId === null
      ? undefined
      : allGroups.find((candidate) => candidate.id === parentGroupId);
  const disabled = isDefault || hasChildren;

  const formatCap = (cap: number) =>
    cap > 0 ? String(cap) : t("web.admin.access.groups.changes.unlimited");

  return (
    <div className="border-border/60 space-y-2 border-t pt-4">
      <Label htmlFor="group-parent">{t("web.admin.access.groups.parent.label")}</Label>
      <Select
        value={parentGroupId === null ? TOP_LEVEL_VALUE : String(parentGroupId)}
        disabled={disabled}
        onValueChange={(value) =>
          onParentGroupIdChange(value === TOP_LEVEL_VALUE ? null : Number(value))
        }
      >
        <SelectTrigger id="group-parent" className="w-full sm:w-80">
          <SelectValue />
        </SelectTrigger>
        <SelectContent className={TOUCH_TARGETS}>
          <SelectItem value={TOP_LEVEL_VALUE}>
            {t("web.admin.access.groups.parent.none")}
          </SelectItem>
          {candidates.map((candidate) => (
            <SelectItem key={candidate.id} value={String(candidate.id)}>
              {candidate.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <p className="text-muted-foreground text-xs">
        {isDefault
          ? t("web.admin.access.groups.parent.lockedDefault")
          : hasChildren
            ? t("web.admin.access.groups.parent.lockedHasChildren")
            : t("web.admin.access.groups.parent.help")}
      </p>
      {selectedParent && (
        <p className="text-muted-foreground bg-muted/40 rounded-lg px-3 py-2 text-xs">
          {t("web.admin.access.groups.parent.ceilingSummary", {
            parent: selectedParent.name,
            streams: formatCap(selectedParent.group_max_streams),
            transcodes: formatCap(selectedParent.group_max_transcodes),
          })}
        </p>
      )}
    </div>
  );
}
