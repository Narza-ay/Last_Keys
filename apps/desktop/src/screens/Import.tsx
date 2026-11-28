// Import from another password manager (spec IMP-1, ADR-0012). The export
// is chosen in a native dialog opened by Rust and read there, in memory; the
// interface only receives a preview without secret values, then a report.

import { useEffect, useMemo, useRef, useState } from "react";
import type { ImportIssue, ImportLoaded, ImportReport, ItemKind, PreviewEntry } from "../api/types";
import { Button, Notice, Toggle } from "../components/controls";
import { Icon, type IconName } from "../components/Icon";
import { useI18n, type MessageKey } from "../i18n";
import { useApp } from "../state/app";

/** Entries shown in the preview (the counts always cover the whole file). */
export const PREVIEW_LIMIT = 1000;

const KIND_ICON: Record<ItemKind, IconName> = {
  login: "globe",
  secure_note: "note",
  payment_card: "card",
  identity: "identity",
};

const STATUS_BADGE: Record<PreviewEntry["status"], string> = {
  new: "badge badge-success",
  duplicate: "badge",
  similar: "badge badge-warning",
};

const STATUS_KEY: Record<PreviewEntry["status"], MessageKey> = {
  new: "import.status.new",
  duplicate: "import.status.duplicate",
  similar: "import.status.similar",
};

/** Field names sent by the importer (crates/lk-import). */
const FIELD_KEY: Record<string, MessageKey> = {
  url: "import.field.url",
  totp: "import.field.totp",
  "card number": "import.field.cardNumber",
  "security code": "import.field.securityCode",
  PIN: "import.field.pin",
  "expiry date": "import.field.expiryDate",
  country: "import.field.country",
  custom_fields: "import.field.customFields",
};

const ISSUE_KEY: Record<string, MessageKey> = {
  kept_as_custom_field: "import.issue.kept_as_custom_field",
  folder_row: "import.issue.folder_row",
  column_count: "import.issue.column_count",
  unknown_type: "import.issue.unknown_type",
  empty_entry: "import.issue.empty_entry",
  invalid_entry: "import.issue.invalid_entry",
};

type Phase =
  | { step: "intro" }
  | { step: "preview"; loaded: ImportLoaded }
  | { step: "report"; fileName: string; report: ImportReport };

function useIssueText() {
  const { t } = useI18n();
  return (issue: ImportIssue): string => {
    const field = "field" in issue ? issue.field : "";
    const fieldKey = FIELD_KEY[field];
    return t(ISSUE_KEY[issue.code] ?? "import.issue.other", { field: fieldKey ? t(fieldKey) : field });
  };
}

export function Import({ onOpenVault }: { onOpenVault: () => void }) {
  const { t } = useI18n();
  const { backend, errorText } = useApp();
  const [phase, setPhase] = useState<Phase>({ step: "intro" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Leaving the screen drops an import waiting for confirmation.
  const pending = useRef(false);
  useEffect(
    () => () => {
      if (pending.current) void backend.importCancel().catch(() => undefined);
    },
    [backend],
  );

  const choose = async () => {
    setBusy(true);
    setError(null);
    try {
      const loaded = await backend.importPickFile("nord_pass", t("import.dialogTitle"));
      // A closed dialog changes nothing (a preview stays valid).
      if (loaded) {
        pending.current = true;
        setPhase({ step: "preview", loaded });
      }
    } catch (err) {
      // A file that cannot be read replaces any earlier preview.
      pending.current = false;
      setPhase({ step: "intro" });
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const commit = async (fileName: string, includeSimilar: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const report = await backend.importCommit(includeSimilar);
      pending.current = false;
      setPhase({ step: "report", fileName, report });
    } catch (err) {
      // The pending import is used up: the file must be chosen again
      // (entries already saved are then recognized as duplicates).
      pending.current = false;
      setPhase({ step: "intro" });
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const cancel = async () => {
    pending.current = false;
    setPhase({ step: "intro" });
    await backend.importCancel().catch(() => undefined);
  };

  return (
    <div className="page">
      <div className="page-inner">
        <header className="page-header">
          <h1>{t("import.title")}</h1>
          <p>{t("import.subtitle")}</p>
        </header>
        {error ? (
          <Notice tone="danger" icon="alert">
            {error}
          </Notice>
        ) : null}
        {phase.step === "intro" ? (
          <Intro busy={busy} onChoose={() => void choose()} />
        ) : phase.step === "preview" ? (
          <Preview
            key={phase.loaded.fileName + phase.loaded.preview.entries.length}
            loaded={phase.loaded}
            busy={busy}
            onChooseOther={() => void choose()}
            onCancel={() => void cancel()}
            onCommit={(includeSimilar) => void commit(phase.loaded.fileName, includeSimilar)}
          />
        ) : (
          <Report
            fileName={phase.fileName}
            report={phase.report}
            onAnother={() => setPhase({ step: "intro" })}
            onOpenVault={onOpenVault}
          />
        )}
      </div>
    </div>
  );
}

function Intro({ busy, onChoose }: { busy: boolean; onChoose: () => void }) {
  const { t } = useI18n();
  return (
    <>
      <div className="card">
        <div className="card-section import-source">
          <div className="choice-icon">
            <Icon name="import" />
          </div>
          <div>
            <strong>{t("import.nordpass")}</strong>
            <span className="muted small">{t("import.nordpassHint")}</span>
          </div>
        </div>
        <div className="card-section">
          <p>{t("import.how")}</p>
        </div>
        <div className="card-section import-actions">
          <Button variant="primary" icon="import" busy={busy} onClick={onChoose}>
            {t("import.choose")}
          </Button>
        </div>
      </div>
      <Notice icon="shield">{t("import.local")}</Notice>
      <Notice tone="warning" icon="info">
        {t("import.format")}
      </Notice>
    </>
  );
}

function Preview({
  loaded,
  busy,
  onChooseOther,
  onCancel,
  onCommit,
}: {
  loaded: ImportLoaded;
  busy: boolean;
  onChooseOther: () => void;
  onCancel: () => void;
  onCommit: (includeSimilar: boolean) => void;
}) {
  const { t, tn } = useI18n();
  const issueText = useIssueText();
  const { preview, fileName } = loaded;
  const { counts } = preview;
  const [includeSimilar, setIncludeSimilar] = useState(false);
  const toImport = counts.new + (includeSimilar ? counts.similar : 0);

  const { byLine, problems } = useMemo(() => {
    const lines = new Set(preview.entries.map((e) => e.line));
    const map = new Map<number, ImportIssue[]>();
    const rest: ImportIssue[] = [];
    for (const issue of preview.issues) {
      if (lines.has(issue.line)) map.set(issue.line, [...(map.get(issue.line) ?? []), issue]);
      else rest.push(issue);
    }
    return { byLine: map, problems: rest };
  }, [preview]);

  const stats: { key: MessageKey; value: number }[] = [
    { key: "import.count.new", value: counts.new },
    { key: "import.count.duplicates", value: counts.duplicates },
    { key: "import.count.similar", value: counts.similar },
    { key: "import.count.failed", value: counts.failed },
    { key: "import.count.warnings", value: counts.warnings },
  ];

  const matchText = (entry: PreviewEntry): string | null => {
    const m = entry.match;
    if (!m) return null;
    const same = entry.status === "duplicate";
    if (m.in === "vault") return t(same ? "import.sameAsVault" : "import.likeVault", { title: m.title });
    return t(same ? "import.sameAsLine" : "import.likeLine", { line: m.line });
  };

  const shown = preview.entries.slice(0, PREVIEW_LIMIT);
  const hidden = preview.entries.length - shown.length;

  return (
    <>
      <div className="card">
        <div className="card-section import-file">
          <Icon name="note" />
          <span className="grow">{t("import.file", { name: fileName })}</span>
          <Button variant="ghost" size="sm" disabled={busy} onClick={onChooseOther}>
            {t("import.chooseOther")}
          </Button>
        </div>
        <div className="card-section">
          <dl className="import-stats">
            {stats.map((s) => (
              <div key={s.key} className="stat">
                <dt>{t(s.key)}</dt>
                <dd>{s.value}</dd>
              </div>
            ))}
          </dl>
        </div>
        {counts.duplicates > 0 ? (
          <div className="card-section">
            <p className="muted small">{t("import.duplicatesHint")}</p>
          </div>
        ) : null}
        {counts.similar > 0 ? (
          <div className="card-section import-similar">
            <Toggle
              label={t("import.includeSimilar")}
              checked={includeSimilar}
              onChange={setIncludeSimilar}
            />
            <p className="muted small">{t("import.includeSimilarHint")}</p>
          </div>
        ) : null}
      </div>

      {preview.entries.length > 0 ? (
        <>
          <h2 className="section-title">{t("import.entries")}</h2>
          <ul className="card import-list" aria-label={t("import.entries")}>
            {shown.map((entry) => {
              const match = matchText(entry);
              const notes = byLine.get(entry.line) ?? [];
              return (
                <li key={entry.line} className="device import-entry" data-status={entry.status}>
                  <div className="device-icon">
                    <Icon name={KIND_ICON[entry.kind]} />
                  </div>
                  <div className="device-body">
                    <div className="device-name">
                      <span className="import-title">{entry.title}</span>
                      {entry.folder ? <span className="tag">{entry.folder}</span> : null}
                    </div>
                    <div className="device-meta">
                      {[t("import.line", { line: entry.line }), entry.subtitle, match]
                        .filter(Boolean)
                        .join(" · ")}
                    </div>
                    {notes.map((issue, i) => (
                      <div key={i} className="import-note">
                        <Icon name="alert" />
                        <span>{issueText(issue)}</span>
                      </div>
                    ))}
                  </div>
                  <span className={STATUS_BADGE[entry.status]}>{t(STATUS_KEY[entry.status])}</span>
                </li>
              );
            })}
          </ul>
          {hidden > 0 ? <p className="muted small">{tn("import.more", hidden)}</p> : null}
        </>
      ) : null}

      {problems.length > 0 ? (
        <>
          <h2 className="section-title">{t("import.problems")}</h2>
          <div className="card card-section">
            <ul className="problem-list" aria-label={t("import.problems")}>
              {problems.map((issue, i) => (
                <li key={i}>
                  <strong>{t("import.line", { line: issue.line })}</strong> — {issueText(issue)}
                </li>
              ))}
            </ul>
          </div>
        </>
      ) : null}

      {preview.ignoredColumns.length > 0 || preview.folders.length > 0 ? (
        <div className="muted small import-details">
          {preview.folders.length > 0 ? (
            <p>{t("import.folders", { folders: preview.folders.join(", ") })}</p>
          ) : null}
          {preview.ignoredColumns.length > 0 ? (
            <p>{t("import.ignoredColumns", { columns: preview.ignoredColumns.join(", ") })}</p>
          ) : null}
        </div>
      ) : null}

      <div className="import-actions">
        {toImport === 0 ? <span className="muted">{t("import.nothing")}</span> : null}
        <Button variant="ghost" disabled={busy} onClick={onCancel}>
          {t("action.cancel")}
        </Button>
        <Button
          variant="primary"
          icon="check"
          busy={busy}
          disabled={toImport === 0}
          onClick={() => onCommit(includeSimilar)}
        >
          {tn("import.submit", toImport)}
        </Button>
      </div>
    </>
  );
}

function Report({
  fileName,
  report,
  onAnother,
  onOpenVault,
}: {
  fileName: string;
  report: ImportReport;
  onAnother: () => void;
  onOpenVault: () => void;
}) {
  const { t, tn } = useI18n();
  const { backend, errorText, toast } = useApp();
  const [deleted, setDeleted] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const { imported } = report;
  const total = imported.logins + imported.notes + imported.cards + imported.identities;

  const rows: { key: MessageKey; value: number }[] = [
    { key: "nav.logins", value: imported.logins },
    { key: "nav.notes", value: imported.notes },
    { key: "nav.cards", value: imported.cards },
    { key: "nav.identities", value: imported.identities },
    { key: "import.skippedDuplicates", value: report.skippedDuplicates },
    { key: "import.skippedSimilar", value: report.skippedSimilar },
    { key: "import.problems", value: report.failed },
  ];

  const deleteFile = async () => {
    setDeleting(true);
    try {
      await backend.importDeleteFile();
      setDeleted(true);
      toast(t("import.deleted"));
    } catch (err) {
      toast(errorText(err), "error");
    } finally {
      setDeleting(false);
    }
  };

  return (
    <>
      <div className="card">
        <div className="card-section import-source">
          <div className="choice-icon">
            <Icon name="check" />
          </div>
          <div>
            <strong>{t("import.doneTitle")}</strong>
            <span className="muted small" role="status">
              {tn("import.done", total)}
            </span>
          </div>
        </div>
        <div className="card-section">
          <dl className="import-report">
            {rows
              .filter((r) => r.value > 0)
              .map((r) => (
                <div key={r.key}>
                  <dt>{t(r.key)}</dt>
                  <dd>{r.value}</dd>
                </div>
              ))}
          </dl>
        </div>
      </div>
      <Notice tone="warning" icon="alert">
        <strong>{t("import.deleteTitle")}</strong>
        <p>{t("import.deleteText")}</p>
        <p className="small">{t("import.deleteCaveat")}</p>
        <div className="import-delete">
          {deleted ? (
            <span className="badge badge-success">
              <Icon name="check" />
              {t("import.deleted")}
            </span>
          ) : (
            <Button variant="danger" icon="trash" busy={deleting} onClick={() => void deleteFile()}>
              {t("import.deleteFile", { name: fileName })}
            </Button>
          )}
        </div>
      </Notice>
      <div className="import-actions">
        <Button variant="ghost" onClick={onAnother}>
          {t("import.another")}
        </Button>
        <Button variant="primary" onClick={onOpenVault}>
          {t("import.openVault")}
        </Button>
      </div>
    </>
  );
}
