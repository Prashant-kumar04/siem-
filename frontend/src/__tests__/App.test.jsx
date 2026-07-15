import "@testing-library/jest-dom/vitest";
import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import App from "../App.jsx";

test("renders the assessment console sign-in surface", () => {
  render(<App />);
  expect(screen.getByRole("heading", { name: /assessment console/i })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /create workspace/i })).toBeInTheDocument();
});
