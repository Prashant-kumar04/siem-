import { expect, test } from "@playwright/test";

test("registration screen is available", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Assessment Console" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Create workspace" })).toBeVisible();
});

