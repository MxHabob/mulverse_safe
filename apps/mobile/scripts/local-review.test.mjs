import { expect, test } from "bun:test";
import cases from "../../../packages/schemas/src/review-cases.json";
import { reviewContent } from "../src/lib/local-review";

for (const [text, verdict, indicators, score] of cases) {
  test(text, () => {
    const result = reviewContent(text);
    expect(result.verdict).toBe(verdict);
    expect(result.indicators).toEqual(indicators);
    expect(result.risk_score).toBe(score);
    expect(result.action).toBe(
      verdict === "high_risk" ? "do_not_proceed" : "verify_independently",
    );
  });
}

test("displays the actual host only", () => {
  expect(
    reviewContent("https://bank.example@other.example/test").hosts,
  ).toEqual(["other.example"]);
});
