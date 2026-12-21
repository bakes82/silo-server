import type { AccessGroup } from "@/api/types";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useT } from "@/i18n";

import { singleLine } from "./accessGroupDraft";
import { ToggleRow } from "./AccessGroupFields";
import { AccessGroupParentSection } from "./AccessGroupParentSection";

interface AccessGroupIdentitySectionProps {
  groupId: number;
  storedIsDefault: boolean;
  isDesktop: boolean;
  name: string;
  description: string;
  isDefault: boolean;
  parentGroupId: number | null;
  allGroups: AccessGroup[];
  onNameChange: (value: string) => void;
  onDescriptionChange: (value: string) => void;
  onIsDefaultChange: (value: boolean) => void;
  onParentGroupIdChange: (value: number | null) => void;
}

export function AccessGroupIdentitySection({
  groupId,
  storedIsDefault,
  isDesktop,
  name,
  description,
  isDefault,
  parentGroupId,
  allGroups,
  onNameChange,
  onDescriptionChange,
  onIsDefaultChange,
  onParentGroupIdChange,
}: AccessGroupIdentitySectionProps) {
  const t = useT();
  const nested = parentGroupId !== null;

  return (
    <div className="surface-panel space-y-4 rounded-2xl border-0 p-5">
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="group-name">{t("web.admin.access.groups.field.name")}</Label>
          <Input
            id="group-name"
            value={name}
            onChange={(event) => onNameChange(event.target.value)}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="group-description">
            {t("web.admin.access.groups.field.description")}
          </Label>
          {isDesktop ? (
            <Input
              id="group-description"
              value={description}
              onChange={(event) => onDescriptionChange(event.target.value)}
              placeholder={t("web.admin.access.groups.field.descriptionPlaceholder")}
            />
          ) : (
            <Textarea
              id="group-description"
              rows={2}
              value={description}
              onChange={(event) => onDescriptionChange(singleLine(event.target.value))}
              onKeyDown={(event) => {
                if (event.key === "Enter") event.preventDefault();
              }}
              enterKeyHint="done"
              placeholder={t("web.admin.access.groups.field.descriptionPlaceholder")}
              className="field-sizing-content max-h-40 min-h-16 resize-none"
            />
          )}
        </div>
      </div>
      <ToggleRow
        label={t("web.admin.access.groups.default.label")}
        description={
          storedIsDefault
            ? t("web.admin.access.groups.default.descriptionLocked")
            : nested
              ? t("web.admin.access.groups.parent.cannotBeDefault")
              : t("web.admin.access.groups.default.description")
        }
        checked={isDefault}
        onCheckedChange={onIsDefaultChange}
        disabled={storedIsDefault || nested}
      />
      <AccessGroupParentSection
        groupId={groupId}
        isDefault={storedIsDefault || isDefault}
        parentGroupId={parentGroupId}
        allGroups={allGroups}
        onParentGroupIdChange={(next) => {
          onParentGroupIdChange(next);
          if (next !== null && isDefault) onIsDefaultChange(false);
        }}
      />
    </div>
  );
}
