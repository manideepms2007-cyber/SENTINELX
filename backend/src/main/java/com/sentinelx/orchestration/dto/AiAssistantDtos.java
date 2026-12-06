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
            List<Map<String, String>> history) {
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
            double confidence) {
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
    public record AiChatResponse(
            @JsonAlias("project_key") String projectKey,
            String intent,
            String mode,
            String reply,
            @JsonAlias("referenced_ids") List<String> referencedIds,
            @JsonAlias("code_fix") AiFixCodeResponse codeFix,
            AiOptimizeCodeResponse optimization,
            @JsonAlias("threat_overview") AiThreatResponse threatOverview,
            @JsonAlias("suggested_prompts") List<String> suggestedPrompts,
            @JsonAlias("safety_notice") String safetyNotice) {
    }
}
