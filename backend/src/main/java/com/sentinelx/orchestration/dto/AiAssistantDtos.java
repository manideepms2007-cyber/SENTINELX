package com.sentinelx.orchestration.dto;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;

/**
 * Request and response contracts for AI Threat Intelligence, Copilot Chat, Code Fix, and Optimizer APIs.
 */
public final class AiAssistantDtos {

    private AiAssistantDtos() {
    }

    public record ThreatAnalyzeRequest(
            Long vulnerabilityId,
            @Size(max = 40000) String codeSnippet,
            @Size(max = 512) String targetUrl) {
    }

    public record AiFixCodeRequest(
            Long vulnerabilityId,
            Long bugId,
            @Size(max = 40000) String code,
            @Size(max = 32) String language,
            @Size(max = 512) String filePath,
            @Min(1) @Max(100000) Integer lineNumber) {
    }

    public record AiOptimizeCodeRequest(
            @NotBlank @Size(max = 40000) String code,
            @Size(max = 32) String language,
            @Size(max = 512) String filePath) {
    }

    public record AiChatRequest(
            @NotBlank @Size(max = 4000) String message,
            Long vulnerabilityId,
            Long bugId,
            @Size(max = 40000) String codeSnippet,
            @Size(max = 32) String language,
            @Min(1) @Max(100000) Integer lineNumber,
            List<Map<String, String>> history,
            @Size(max = 32) String preferredProvider,
            Boolean freeOnly) {

        public AiChatRequest(
                String message,
                Long vulnerabilityId,
                Long bugId,
                String codeSnippet,
                String language,
                Integer lineNumber,
                List<Map<String, String>> history) {
            this(message, vulnerabilityId, bugId, codeSnippet, language, lineNumber,
                    history, "auto", Boolean.TRUE);
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AttackChainBrief(
            @JsonAlias("chain_id") String chainId,
            String title,
            String severity,
            String summary,
            @JsonAlias("mitigation_priority") String mitigationPriority,
            @JsonAlias("linked_items") List<String> linkedItems) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ThreatBriefItem(
            @JsonAlias("threat_id") String threatId,
            @JsonAlias("finding_id") Long findingId,
            String title,
            String severity,
            @JsonAlias("cvss_score") double cvssScore,
            String status,
            @JsonAlias("cwe_id") String cweId,
            @JsonAlias("owasp_category") String owaspCategory,
            String what,
            String where,
            String why,
            String impact,
            @JsonAlias("recommended_fix") String recommendedFix,
            @JsonAlias("verification_step") String verificationStep,
            double confidence,
            @JsonAlias("evidence_level") String evidenceLevel,
            @JsonAlias("in_cisa_kev") Boolean inCisaKev,
            @JsonAlias("reachability_status") String reachabilityStatus,
            @JsonAlias("aspm_priority_tier") String aspmPriorityTier) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AiThreatResponse(
            @JsonAlias("project_key") String projectKey,
            @JsonAlias("target_url") String targetUrl,
            String engine,
            @JsonAlias("risk_score") int riskScore,
            @JsonAlias("risk_level") String riskLevel,
            @JsonAlias("open_vulnerabilities_count") int openVulnerabilitiesCount,
            @JsonAlias("open_qa_bugs_count") int openQaBugsCount,
            @JsonAlias("severity_breakdown") Map<String, Integer> severityBreakdown,
            @JsonAlias("executive_summary") String executiveSummary,
            @JsonAlias("attack_chains") List<AttackChainBrief> attackChains,
            List<ThreatBriefItem> threats,
            @JsonAlias("safety_notice") String safetyNotice) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ChangedLineBrief(
            @JsonAlias("line_number") int lineNumber,
            @JsonAlias("original_line") String originalLine,
            @JsonAlias("fixed_line") String fixedLine,
            String reason) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AiFixCodeResponse(
            String engine,
            Boolean evaluated,
            String language,
            @JsonAlias("file_path") String filePath,
            @JsonAlias("error_line_number") int errorLineNumber,
            @JsonAlias("rule_id") String ruleId,
            @JsonAlias("cwe_id") String cweId,
            @JsonAlias("issue_summary") String issueSummary,
            String explanation,
            @JsonAlias("original_code") String originalCode,
            @JsonAlias("fixed_code") String fixedCode,
            @JsonAlias("unified_diff") String unifiedDiff,
            @JsonAlias("changed_lines") List<ChangedLineBrief> changedLines,
            @JsonAlias("verification_steps") List<String> verificationSteps,
            @JsonAlias("safety_notice") String safetyNotice) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record OptimizationBrief(
            String category,
            String title,
            @JsonAlias("line_number") int lineNumber,
            @JsonAlias("complexity_before") String complexityBefore,
            @JsonAlias("complexity_after") String complexityAfter,
            String impact,
            String explanation) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AiOptimizeCodeResponse(
            String engine,
            Boolean evaluated,
            String language,
            @JsonAlias("optimizations_count") int optimizationsCount,
            @JsonAlias("estimated_complexity_before") String estimatedComplexityBefore,
            @JsonAlias("estimated_complexity_after") String estimatedComplexityAfter,
            @JsonAlias("speedup_summary") String speedupSummary,
            @JsonAlias("original_code") String originalCode,
            @JsonAlias("optimized_code") String optimizedCode,
            @JsonAlias("unified_diff") String unifiedDiff,
            List<OptimizationBrief> optimizations,
            @JsonAlias("safety_notice") String safetyNotice) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record EvidenceReferenceBrief(
            @JsonAlias("source_type") String sourceType,
            @JsonAlias("ref_id") String refId,
            String snippet,
            @JsonAlias("file_path") String filePath,
            @JsonAlias("endpoint_url") String endpointUrl) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record RootCauseHypothesisBrief(
            @JsonAlias("hypothesis_id") String hypothesisId,
            String category,
            String title,
            @JsonAlias("evidence_level") String evidenceLevel,
            double confidence,
            @JsonAlias("root_cause_summary") String rootCauseSummary,
            @JsonAlias("causal_chain") List<String> causalChain,
            @JsonAlias("evidence_refs") List<EvidenceReferenceBrief> evidenceRefs,
            @JsonAlias("recommended_action") String recommendedAction,
            @JsonAlias("verification_step") String verificationStep) {
    }

    public record AiRootCauseRequest(
            @Size(max = 512) String targetUrl,
            @Size(max = 40) List<@Size(max = 500) String> logs) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AiRootCauseResponse(
            Long reportId,
            @JsonAlias("project_key") String projectKey,
            String engine,
            @JsonAlias("primary_category") String primaryCategory,
            @JsonAlias("faithfulness_score") Double faithfulnessScore,
            @JsonAlias("observed_facts_count") int observedFactsCount,
            @JsonAlias("inferred_count") int inferredCount,
            @JsonAlias("hypotheses_count") int hypothesesCount,
            @JsonAlias("correlated_signals") List<String> correlatedSignals,
            List<RootCauseHypothesisBrief> hypotheses,
            @JsonAlias("executive_summary") String executiveSummary,
            @JsonAlias("safety_notice") String safetyNotice) {
    }

    public record AiGenerateTestsRequest(
            @Size(max = 512) String targetUrl,
            @Min(1) @Max(20) Integer maxCases,
            @Size(max = 10) List<@Size(max = 300) String> candidatePrompts) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record GeneratedTestSpecSummary(
            Long id,
            @JsonAlias("spec_key") String specKey,
            @JsonAlias("suite_type") String suiteType,
            String title,
            @JsonAlias("target_url") String targetUrl,
            String priority,
            String framework,
            String rationale,
            @JsonAlias("evidence_level") String evidenceLevel,
            @JsonAlias("cited_refs") List<String> citedRefs,
            @JsonAlias("steps_or_assertions") List<String> stepsOrAssertions,
            @JsonAlias("code_preview") String codePreview,
            @JsonAlias("dedup_fingerprint") String dedupFingerprint,
            @JsonAlias("requires_human_review") Boolean requiresHumanReview,
            @JsonAlias("review_status") String reviewStatus) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AiGenerateTestsResponse(
            @JsonAlias("project_key") String projectKey,
            String engine,
            @JsonAlias("generated_count") int generatedCount,
            @JsonAlias("skipped_duplicate_count") int skippedDuplicateCount,
            @JsonAlias("skipped_destructive_count") int skippedDestructiveCount,
            @JsonAlias("test_cases") List<GeneratedTestSpecSummary> testCases,
            @JsonAlias("guardrails_applied") List<String> guardrailsApplied,
            @JsonAlias("safety_notice") String safetyNotice) {
    }

    public record ReviewGeneratedTestRequest(
            @NotBlank @Size(max = 24) String decision) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AiProviderSummary(
            @JsonAlias("provider_id") String providerId,
            @JsonAlias("display_name") String displayName,
            @JsonAlias("cost_tier") String costTier,
            @JsonAlias("is_free_tier") boolean freeTier,
            boolean configured,
            String model,
            @JsonAlias("env_vars") List<String> envVars,
            @JsonAlias("free_quota_note") String freeQuotaNote,
            @JsonAlias("signup_url") String signupUrl) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AiProvidersCatalogResponse(
            @JsonAlias("free_only_default") boolean freeOnlyDefault,
            List<AiProviderSummary> providers) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AiChatResponse(
            @JsonAlias("project_key") String projectKey,
            String intent,
            String mode,
            @JsonAlias("llm_evaluated") Boolean llmEvaluated,
            @JsonAlias("provider_status") String providerStatus,
            @JsonAlias("provider_errors") Map<String, String> providerErrors,
            String reply,
            @JsonAlias("referenced_ids") List<String> referencedIds,
            @JsonAlias("code_fix") AiFixCodeResponse codeFix,
            AiOptimizeCodeResponse optimization,
            @JsonAlias("threat_overview") AiThreatResponse threatOverview,
            @JsonAlias("root_cause_report") AiRootCauseResponse rootCauseReport,
            @JsonAlias("generated_tests") AiGenerateTestsResponse generatedTests,
            @JsonAlias("agent_provider") String agentProvider,
            @JsonAlias("agent_model") String agentModel,
            @JsonAlias("agent_cost_tier") String agentCostTier,
            @JsonAlias("attempted_providers") List<String> attemptedProviders,
            @JsonAlias("suggested_prompts") List<String> suggestedPrompts,
            @JsonAlias("safety_notice") String safetyNotice) {
    }
}
