import { randomUUID } from "node:crypto";
import { CONTROL_SEED_DATA, PREVIOUS_RUBRIC_VERSION, RUBRIC_VERSION } from "./controls.js";
import {
  Assessment,
  ControlDefinition,
  ControlResponse,
  Organization,
  ScoreResult,
  User,
} from "./types.js";

class InMemoryStore {
  organizations = new Map<string, Organization>();
  users = new Map<string, User>();
  userByEmail = new Map<string, string>();
  controls = new Map<string, ControlDefinition>();
  assessments = new Map<string, Assessment>();
  responses = new Map<string, ControlResponse>();
  scores = new Map<string, ScoreResult>();

  nextResponseId = 1;
  nextScoreId = 1;

  metrics = {
    assessmentsCreated: 0,
    scanUploads: 0,
    scanUploadFailures: 0,
    siemSyncs: 0,
    scoresComputed: 0,
  };

  constructor() {
    this.seedControlsForVersion(RUBRIC_VERSION);
    this.seedControlsForVersion(PREVIOUS_RUBRIC_VERSION);
  }

  seedControlsForVersion(rubricVersion: string): void {
    const autoSeed = process.env.AUTO_SEED_CONTROLS !== "false";
    if (!autoSeed) return;
    for (const item of CONTROL_SEED_DATA) {
      const existing = Array.from(this.controls.values()).find(
        (c) => c.code === item.code && c.rubric_version === rubricVersion,
      );
      if (!existing) {
        const id = randomUUID();
        this.controls.set(id, {
          id,
          rubric_version: rubricVersion,
          ...item,
          siem_key: rubricVersion === PREVIOUS_RUBRIC_VERSION ? null : item.siem_key,
        });
      }
    }
  }

  getControlsByRubric(rubricVersion: string, sortByCategory = true): ControlDefinition[] {
    const list = Array.from(this.controls.values()).filter(
      (control) => control.rubric_version === rubricVersion,
    );
    return list.sort((a, b) => {
      if (sortByCategory) {
        const catCmp = a.category.localeCompare(b.category);
        if (catCmp !== 0) return catCmp;
      }
      return a.code.localeCompare(b.code);
    });
  }

  getResponsesForAssessment(assessmentId: string): ControlResponse[] {
    return Array.from(this.responses.values()).filter(
      (response) => response.assessment_id === assessmentId,
    );
  }

  getScoresForAssessment(assessmentId: string): ScoreResult[] {
    return Array.from(this.scores.values())
      .filter((score) => score.assessment_id === assessmentId)
      .sort((a, b) => a.category.localeCompare(b.category));
  }

  deleteScoresForAssessment(assessmentId: string): void {
    for (const [key, score] of this.scores.entries()) {
      if (score.assessment_id === assessmentId) {
        this.scores.delete(key);
      }
    }
  }

  serializeAssessment(assessment: Assessment) {
    return {
      id: assessment.id,
      org_id: assessment.org_id,
      status: assessment.status,
      rubric_version: assessment.rubric_version,
      created_at: assessment.created_at,
      completed_at: assessment.completed_at,
      responses: this.getResponsesForAssessment(assessment.id).map((r) => ({
        id: r.id,
        assessment_id: r.assessment_id,
        control_id: r.control_id,
        source: r.source,
        status: r.status,
        raw_value: r.raw_value,
        updated_at: r.updated_at,
      })),
      scores: this.getScoresForAssessment(assessment.id).map((s) => ({
        category: s.category,
        score: s.score,
        overall_score: s.overall_score,
        maturity_level: s.maturity_level,
        computed_at: s.computed_at,
      })),
    };
  }
}

export const store = new InMemoryStore();
