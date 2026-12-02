// Automated accessibility audit (criterion V-U2): axe-core checks every
// screen and dialog of the interface against WCAG 2.0, 2.1 and 2.2 levels A
// and AA, in both themes and both languages. Automated checks find only part
// of the problems (about a third, by axe's own estimate): keyboard use,
// screen-reader wording and focus order are also covered by the other tests
// and by the manual audit before v0.1.

import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const WCAG = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"];

async function audit(page: Page, label: string) {
  // Entry animations start transparent: wait for them to finish.
  await page.waitForTimeout(400);
  const results = await new AxeBuilder({ page }).withTags(WCAG).analyze();
  const report = results.violations.map((v) => ({
    rule: v.id,
    impact: v.impact,
    help: v.help,
    nodes: v.nodes.slice(0, 5).map((n) => `${n.target.join(" ")}: ${n.failureSummary?.split("\n").slice(1).join(" ") ?? ""}`),
  }));
  expect(report, `${label}: ${JSON.stringify(report, null, 2)}`).toEqual([]);
}

async function open(page: Page, query: string) {
  await page.goto(`/${query}`);
}

async function openVault(page: Page, query: string) {
  await open(page, query);
  await expect(page.getByRole("navigation")).toBeVisible();
}

for (const [lang, theme] of [
  ["en", "light"],
  ["en", "dark"],
  ["fr", "light"],
  ["fr", "dark"],
] as const) {
  const q = (state: string, extra = "") => `?state=${state}&lang=${lang}&theme=${theme}${extra}`;
  const t = <T extends string | RegExp>(en: T, fr: T): T => (lang === "en" ? en : fr);

  test.describe(`${lang}, ${theme} theme`, () => {
    test("first start, creation form and recovery key", async ({ page }) => {
      await open(page, q("fresh"));
      await expect(page.getByRole("button", { name: t("Create a new vault", "Créer un nouveau coffre") }).first()).toBeVisible();
      await audit(page, "welcome");
      await page.getByRole("button", { name: t("Create a new vault", "Créer un nouveau coffre") }).first().click();
      await audit(page, "create vault");
      const password = page.getByLabel(t("Master password", "Mot de passe maître"), { exact: true });
      await password.fill("a long master passphrase");
      await page.getByLabel(t("Confirm the master password", "Confirmez le mot de passe maître")).fill("a long master passphrase");
      await page.getByRole("button", { name: t("Create my vault", "Créer mon coffre") }).click();
      await expect(page.getByTestId("recovery-key")).toBeVisible();
      await audit(page, "recovery key");
    });

    test("unlock and recovery key unlock", async ({ page }) => {
      await open(page, q("locked"));
      await expect(page.getByLabel(t("Master password", "Mot de passe maître"))).toBeVisible();
      await audit(page, "unlock");
      await page.getByRole("button", { name: t(/Forgot your master password/, /Mot de passe maître oublié/) }).click();
      await audit(page, "unlock with the recovery key");
    });

    test("vault, item details, editor and delete dialog", async ({ page }) => {
      await openVault(page, q("unlocked"));
      await audit(page, "vault list");
      await page.getByRole("option", { name: /GitHub/ }).click();
      await audit(page, "login details");
      await page.getByRole("option", { name: /Visa/ }).click();
      await audit(page, "card details");
      await page.getByRole("option", { name: /Identit/ }).first().click();
      await audit(page, "identity details");
      await page.locator("article header").getByRole("button", { name: t("Edit", "Modifier") }).click();
      await audit(page, "identity editor");
      await page.keyboard.press("Escape");
      await page.getByRole("option", { name: /GitHub/ }).click();
      await page.locator("article header").getByRole("button", { name: t("Delete", "Supprimer") }).click();
      await expect(page.getByRole("dialog")).toBeVisible();
      await audit(page, "delete dialog");
    });

    test("new item type picker and login editor", async ({ page }) => {
      await openVault(page, q("unlocked"));
      await page.getByRole("button", { name: t("New item", "Nouvel élément") }).first().click();
      await audit(page, "type picker");
      await page.getByRole("main").getByRole("button", { name: t(/^Login/, /^Identifiant/) }).click();
      await audit(page, "login editor");
    });

    test("generator, import, devices and settings", async ({ page }) => {
      await openVault(page, q("unlocked", "&registered=1&bridge=1"));
      await page.getByRole("button", { name: t("Generator", "Générateur") }).click();
      await audit(page, "generator");
      await page.getByRole("button", { name: t("Passphrase", "Phrase de passe") }).click();
      await audit(page, "passphrase generator");
      await page.getByRole("button", { name: t("Import", "Importer"), exact: true }).click();
      await audit(page, "import");
      await page.getByRole("button", { name: t("Choose the CSV file…", "Choisir le fichier CSV…") }).click();
      await expect(page.getByRole("list", { name: t("Entries", "Entrées") })).toBeVisible();
      await audit(page, "import preview");
      await page.getByRole("button", { name: t(/^Import \d+ items?$/, /^Importer \d+ éléments?$/) }).click();
      await audit(page, "import report");
      await page.getByRole("button", { name: t("Devices", "Appareils") }).click();
      await audit(page, "devices");
      await page.getByRole("button", { name: t("Settings", "Réglages") }).click();
      await audit(page, "settings");
    });

    test("pairing dialog", async ({ page }) => {
      await open(page, q("unlocked", "&bridge=1&pairing=1"));
      await expect(page.getByRole("dialog")).toBeVisible();
      await audit(page, "pairing dialog");
    });
  });
}
