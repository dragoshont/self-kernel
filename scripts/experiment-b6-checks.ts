import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { B6_TASK_FIXTURE_DIGEST, labeledDigestB6, type B6TaskFixture, type B6TaskMilestone } from "./experiment-b6-protocol.js";
import type { ApplicationCheck, WorkflowMilestone } from "./experiment-b4-check.js";

export const B6_CHECKS_SCHEMA = "self-kernel.experiment-b6.checks/1" as const;

export interface B6SupplementalMilestoneChecks {
  readonly milestoneId: string;
  readonly rationale: string;
  readonly checks: readonly ApplicationCheck[];
}

export interface B6SupplementalChecks {
  readonly schemaVersion: typeof B6_CHECKS_SCHEMA;
  readonly id: string;
  readonly baseFixtureDigest: typeof B6_TASK_FIXTURE_DIGEST;
  readonly purpose: string;
  readonly milestones: readonly B6SupplementalMilestoneChecks[];
}

export interface B6LoadedChecks {
  readonly fixture: B6SupplementalChecks;
  readonly digest: string;
  readonly failures: readonly string[];
}

export async function loadB6SupplementalChecks(
  repositoryRoot: string,
  taskFixture: B6TaskFixture,
  expectedDigest: string,
): Promise<B6LoadedChecks> {
  const fixture = JSON.parse(await readFile(join(repositoryRoot, "scripts/experiment-b6-checks.json"), "utf8")) as B6SupplementalChecks;
  const failures = validateB6SupplementalChecks(fixture, taskFixture, expectedDigest);
  deepFreeze(fixture);
  return { fixture, digest: labeledDigestB6(fixture), failures };
}

export function validateB6SupplementalChecks(
  fixture: B6SupplementalChecks,
  taskFixture: B6TaskFixture,
  expectedDigest: string,
): string[] {
  const failures: string[] = [];
  if (fixture.schemaVersion !== B6_CHECKS_SCHEMA) failures.push("B6 supplemental checks schema mismatch");
  if (fixture.baseFixtureDigest !== B6_TASK_FIXTURE_DIGEST || fixture.baseFixtureDigest !== labeledDigestB6(taskFixture)) {
    failures.push("B6 supplemental checks do not pin the historical B4 task fixture");
  }
  const digest = labeledDigestB6(fixture);
  if (digest !== expectedDigest) failures.push(`B6 supplemental check digest mismatch: ${digest}`);
  if (!Array.isArray(fixture.milestones) || fixture.milestones.length !== taskFixture.milestones.length) {
    failures.push("B6 supplemental checks must cover every historical milestone once");
  }
  const ids = fixture.milestones.map(({ milestoneId }) => milestoneId);
  if (new Set(ids).size !== ids.length ||
      JSON.stringify(ids) !== JSON.stringify(taskFixture.milestones.map(({ id }) => id))) {
    failures.push("B6 supplemental checks are out of order or duplicate a milestone");
  }
  for (const entry of fixture.milestones) {
    if (!entry.rationale.trim() || !Array.isArray(entry.checks) || entry.checks.length === 0) {
      failures.push(`B6 supplemental checks for ${entry.milestoneId} are empty or unexplained`);
    }
    for (const check of entry.checks) {
      if (!Array.isArray(check.args) || ("result" in check) === ("error" in check)) {
        failures.push(`B6 supplemental check for ${entry.milestoneId} must have exactly one result or error expectation`);
      }
    }
  }
  return failures;
}

export function baseB6Milestones(taskFixture: B6TaskFixture): WorkflowMilestone[] {
  return taskFixture.milestones.map(mutableB6Milestone);
}

export function supplementalB6Milestone(
  fixture: B6TaskFixture,
  supplemental: B6SupplementalChecks,
  milestoneId: string,
): { milestone: WorkflowMilestone; rationale: string } {
  const milestone = fixture.milestones.find(({ id }) => id === milestoneId);
  const addition = supplemental.milestones.find((entry) => entry.milestoneId === milestoneId);
  if (!milestone || !addition) throw new Error(`B6 supplemental checks are missing ${milestoneId}`);
  return {
    milestone: {
      id: milestone.id,
      signature: milestone.signature,
      requirement: milestone.requirement,
      checks: addition.checks.map((check) => ({ ...check, args: [...check.args] })),
    },
    rationale: addition.rationale,
  };
}

export function cumulativeB6SupplementalMilestones(
  fixture: B6TaskFixture,
  supplemental: B6SupplementalChecks,
  through: number,
): WorkflowMilestone[] {
  return fixture.milestones.slice(0, through + 1).map((milestone) =>
    supplementalB6Milestone(fixture, supplemental, milestone.id).milestone,
  );
}

export function mutableB6Milestone(milestone: B6TaskMilestone): WorkflowMilestone {
  return {
    id: milestone.id,
    signature: milestone.signature,
    requirement: milestone.requirement,
    checks: milestone.checks.map((check) => ({ ...check, args: [...check.args] })) as ApplicationCheck[],
  };
}

function deepFreeze(value: unknown): void {
  if (!value || typeof value !== "object" || Object.isFrozen(value)) return;
  for (const child of Object.values(value as Record<string, unknown>)) deepFreeze(child);
  Object.freeze(value);
}
