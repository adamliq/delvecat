import { useMemo } from "react";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { onboardingSteps, type StepState } from "../lib/onboarding";

const MARK: Record<StepState, string> = { done: "✓", todo: "✗", unknown: "?" };
const WORD: Record<StepState, string> = { done: "done", todo: "to do", unknown: "not known" };

/** A sourcetype's onboarding at a glance: each step done, to do or not known from the build. */
export function OnboardingChecklist({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const steps = useMemo(() => (entity.type === "sourcetype" ? onboardingSteps(catalog, entity) : []), [catalog, entity]);
  if (entity.type !== "sourcetype") return null;
  const done = steps.filter((s) => s.state === "done").length;
  return (
    <section aria-labelledby="onb-h">
      <h2 id="onb-h">Onboarding <span className="muted small">({done} of {steps.length} done)</span></h2>
      <ul className="plain-list onboarding">
        {steps.map((s) => (
          <li key={s.key} className={`onb-${s.state}`}>
            <span className="onb-mark" aria-hidden="true">{MARK[s.state]}</span>{" "}
            <strong>{s.label}</strong> <span className="visually-hidden">({WORD[s.state]})</span>
            <span className="muted small"> · {s.detail}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}
