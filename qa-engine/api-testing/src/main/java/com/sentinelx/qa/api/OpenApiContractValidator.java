package com.sentinelx.qa.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Recursive OpenAPI 3.x / Swagger 2.0 specification parser, JSON Schema validator, and BVA payload generator.
 */
public final class OpenApiContractValidator {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");
    private static final Set<String> SUPPORTED_METHODS = Set.of(
            "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS");

    private OpenApiContractValidator() {
    }

    public record ParsedOperation(
            String path,
            String method,
            List<ParameterRule> parameters,
            JsonNode requestSchema,
            JsonNode successResponseSchema,
            Set<Integer> documentedSuccessCodes) {
    }

    public record ParameterRule(
            String name,
            String inLocation,
            boolean required,
            JsonNode schema) {
    }

    public record ParsedSpec(
            String version,
            JsonNode rootNode,
            List<ParsedOperation> operations) {
    }

    public static ParsedSpec parse(String rawSpecJson) {
        if (rawSpecJson == null || rawSpecJson.isBlank()) {
            throw new IllegalArgumentException("OpenAPI specification JSON must not be blank");
        }
        try {
            JsonNode root = MAPPER.readTree(rawSpecJson);
            String version = root.has("openapi")
                    ? root.path("openapi").asText("3.0")
                    : root.path("swagger").asText("unknown");
            List<ParsedOperation> ops = new ArrayList<>();
            JsonNode paths = root.path("paths");
            if (paths.isObject()) {
                Iterator<Map.Entry<String, JsonNode>> pathIt = paths.fields();
                while (pathIt.hasNext()) {
                    Map.Entry<String, JsonNode> pathEntry = pathIt.next();
                    String path = pathEntry.getKey();
                    JsonNode pathItem = pathEntry.getValue();
                    if (!pathItem.isObject()) {
                        continue;
                    }
                    Iterator<Map.Entry<String, JsonNode>> methodIt = pathItem.fields();
                    while (methodIt.hasNext()) {
                        Map.Entry<String, JsonNode> mEntry = methodIt.next();
                        String method = mEntry.getKey().toUpperCase(Locale.ROOT);
                        if (!SUPPORTED_METHODS.contains(method) || !mEntry.getValue().isObject()) {
                            continue;
                        }
                        ops.add(parseOperation(root, path, method, mEntry.getValue()));
                    }
                }
            }
            return new ParsedSpec(version, root, List.copyOf(ops));
        } catch (Exception ex) {
            throw new IllegalArgumentException("Invalid OpenAPI specification JSON: " + ex.getMessage(), ex);
        }
    }

    private static ParsedOperation parseOperation(JsonNode root, String path, String method, JsonNode opNode) {
        List<ParameterRule> params = new ArrayList<>();
        JsonNode rawParams = opNode.path("parameters");
        if (rawParams.isArray()) {
            for (JsonNode p : rawParams) {
                JsonNode resolvedParam = resolveRef(root, p, new LinkedHashSet<>());
                if (resolvedParam.isObject()) {
                    String name = resolvedParam.path("name").asText("");
                    String inLoc = resolvedParam.path("in").asText("query");
                    boolean required = resolvedParam.path("required").asBoolean(false);
                    JsonNode schema = resolveRef(root, resolvedParam.path("schema"), new LinkedHashSet<>());
                    if (!name.isBlank()) {
                        params.add(new ParameterRule(name, inLoc, required, schema));
                    }
                }
            }
        }

        JsonNode reqSchema = null;
        JsonNode reqContent = resolveRef(root, opNode.path("requestBody"), new LinkedHashSet<>())
                .path("content").path("application/json").path("schema");
        if (!reqContent.isMissingNode() && !reqContent.isNull()) {
            reqSchema = resolveRef(root, reqContent, new LinkedHashSet<>());
        }

        JsonNode respSchema = null;
        Set<Integer> successCodes = new LinkedHashSet<>();
        JsonNode responses = opNode.path("responses");
        if (responses.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> rIt = responses.fields();
            while (rIt.hasNext()) {
                Map.Entry<String, JsonNode> entry = rIt.next();
                String codeKey = entry.getKey();
                if (codeKey.matches("2\\d\\d")) {
                    successCodes.add(Integer.parseInt(codeKey));
                    if (respSchema == null) {
                        JsonNode rObj = resolveRef(root, entry.getValue(), new LinkedHashSet<>());
                        JsonNode schemaV3 = rObj.path("content").path("application/json").path("schema");
                        JsonNode schemaV2 = rObj.path("schema");
                        JsonNode chosen = !schemaV3.isMissingNode() ? schemaV3 : schemaV2;
                        if (!chosen.isMissingNode() && !chosen.isNull()) {
                            respSchema = resolveRef(root, chosen, new LinkedHashSet<>());
                        }
                    }
                }
            }
        }
        if (successCodes.isEmpty()) {
            successCodes.add(200);
        }
        return new ParsedOperation(path, method, List.copyOf(params), reqSchema, respSchema, Set.copyOf(successCodes));
    }

    public static List<String> validateJsonAgainstSchema(JsonNode rootSpec, JsonNode schema, JsonNode payload) {
        List<String> violations = new ArrayList<>();
        validateNode(rootSpec, schema, payload, "$", violations, new LinkedHashSet<>());
        return List.copyOf(violations);
    }

    private static void validateNode(
            JsonNode rootSpec,
            JsonNode rawSchema,
            JsonNode value,
            String pointer,
            List<String> violations,
            Set<String> visitedRefs) {
        if (rawSchema == null || rawSchema.isMissingNode() || rawSchema.isNull()) {
            return;
        }
        JsonNode schema = resolveRef(rootSpec, rawSchema, visitedRefs);
        if (value == null || value.isNull()) {
            if (!schema.path("nullable").asBoolean(false) && schema.has("type")) {
                violations.add(pointer + ": unexpected null for type '" + schema.path("type").asText() + "'");
            }
            return;
        }

        String type = schema.path("type").asText("");
        if (!type.isBlank() && !matchesType(type, value)) {
            violations.add(pointer + ": expected JSON type '" + type + "' but found " + value.getNodeType());
            return;
        }

        if (schema.has("enum") && schema.path("enum").isArray()) {
            boolean matched = false;
            String actual = value.asText();
            for (JsonNode allowed : schema.path("enum")) {
                if (allowed.equals(value) || allowed.asText().equals(actual)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                violations.add(pointer + ": value '" + value.asText() + "' outside documented enum");
            }
        }

        if (value.isTextual()) {
            validateStringConstraints(schema, value.asText(), pointer, violations);
        } else if (value.isNumber()) {
            validateNumberConstraints(schema, value.asDouble(), pointer, violations);
        } else if (value.isArray()) {
            validateArrayConstraints(rootSpec, schema, value, pointer, violations, visitedRefs);
        } else if (value.isObject()) {
            validateObjectConstraints(rootSpec, schema, value, pointer, violations, visitedRefs);
        }
    }

    private static void validateStringConstraints(
            JsonNode schema, String text, String pointer, List<String> violations) {
        if (schema.has("minLength") && text.length() < schema.path("minLength").asInt()) {
            violations.add(pointer + ": string length " + text.length()
                    + " < minLength " + schema.path("minLength").asInt());
        }
        if (schema.has("maxLength") && text.length() > schema.path("maxLength").asInt()) {
            violations.add(pointer + ": string length " + text.length()
                    + " > maxLength " + schema.path("maxLength").asInt());
        }
        if (schema.has("pattern")) {
            String regex = schema.path("pattern").asText("");
            if (!regex.isBlank() && !Pattern.compile(regex).matcher(text).find()) {
                violations.add(pointer + ": value violates regex pattern '" + regex + "'");
            }
        }
        if (schema.has("format")) {
            String fmt = schema.path("format").asText("").toLowerCase(Locale.ROOT);
            if ("email".equals(fmt) && !EMAIL_PATTERN.matcher(text).matches()) {
                violations.add(pointer + ": invalid email format");
            } else if ("uuid".equals(fmt) && !UUID_PATTERN.matcher(text).matches()) {
                violations.add(pointer + ": invalid uuid format");
            } else if ("uri".equals(fmt) && !(text.startsWith("http://") || text.startsWith("https://"))) {
                violations.add(pointer + ": invalid uri format");
            }
        }
    }

    private static void validateNumberConstraints(
            JsonNode schema, double num, String pointer, List<String> violations) {
        if (schema.has("minimum") && num < schema.path("minimum").asDouble()) {
            violations.add(pointer + ": number " + num + " < minimum " + schema.path("minimum").asDouble());
        }
        if (schema.has("maximum") && num > schema.path("maximum").asDouble()) {
            violations.add(pointer + ": number " + num + " > maximum " + schema.path("maximum").asDouble());
        }
    }

    private static void validateArrayConstraints(
            JsonNode rootSpec,
            JsonNode schema,
            JsonNode arrayNode,
            String pointer,
            List<String> violations,
            Set<String> visitedRefs) {
        if (schema.has("minItems") && arrayNode.size() < schema.path("minItems").asInt()) {
            violations.add(pointer + ": array size " + arrayNode.size()
                    + " < minItems " + schema.path("minItems").asInt());
        }
        if (schema.has("maxItems") && arrayNode.size() > schema.path("maxItems").asInt()) {
            violations.add(pointer + ": array size " + arrayNode.size()
                    + " > maxItems " + schema.path("maxItems").asInt());
        }
        JsonNode itemSchema = schema.path("items");
        if (!itemSchema.isMissingNode() && !itemSchema.isNull()) {
            int checkLimit = Math.min(arrayNode.size(), 10);
            for (int i = 0; i < checkLimit; i++) {
                validateNode(rootSpec, itemSchema, arrayNode.get(i), pointer + "[" + i + "]", violations, visitedRefs);
            }
        }
    }

    private static void validateObjectConstraints(
            JsonNode rootSpec,
            JsonNode schema,
            JsonNode objNode,
            String pointer,
            List<String> violations,
            Set<String> visitedRefs) {
        if (schema.has("required") && schema.path("required").isArray()) {
            for (JsonNode reqField : schema.path("required")) {
                String name = reqField.asText();
                if (!objNode.has(name) || objNode.get(name).isNull()) {
                    violations.add(pointer + "." + name + ": missing required property");
                }
            }
        }
        JsonNode props = schema.path("properties");
        if (props.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> pIt = props.fields();
            while (pIt.hasNext()) {
                Map.Entry<String, JsonNode> prop = pIt.next();
                if (objNode.has(prop.getKey())) {
                    validateNode(
                            rootSpec,
                            prop.getValue(),
                            objNode.get(prop.getKey()),
                            pointer + "." + prop.getKey(),
                            violations,
                            visitedRefs);
                }
            }
            if (schema.has("additionalProperties") && schema.path("additionalProperties").isBoolean()
                    && !schema.path("additionalProperties").asBoolean(true)) {
                Iterator<String> actualNames = objNode.fieldNames();
                while (actualNames.hasNext()) {
                    String f = actualNames.next();
                    if (!props.has(f)) {
                        violations.add(pointer + "." + f + ": unexpected additional property forbidden by schema");
                    }
                }
            }
        }
    }

    public static ObjectNode synthesizeValidSeedObject(JsonNode rootSpec, JsonNode rawSchema) {
        ObjectNode out = MAPPER.createObjectNode();
        if (rawSchema == null || rawSchema.isMissingNode()) {
            return out;
        }
        JsonNode schema = resolveRef(rootSpec, rawSchema, new LinkedHashSet<>());
        JsonNode props = schema.path("properties");
        if (!props.isObject()) {
            return out;
        }
        Iterator<Map.Entry<String, JsonNode>> it = props.fields();
        while (it.hasNext()) {
            Map.Entry<String, JsonNode> entry = it.next();
            String field = entry.getKey();
            JsonNode propSchema = resolveRef(rootSpec, entry.getValue(), new LinkedHashSet<>());
            String type = propSchema.path("type").asText("string").toLowerCase(Locale.ROOT);
            if (propSchema.has("enum") && propSchema.path("enum").isArray() && !propSchema.path("enum").isEmpty()) {
                out.set(field, propSchema.path("enum").get(0));
            } else {
                switch (type) {
                    case "integer" -> out.put(field, propSchema.path("minimum").asInt(1));
                    case "number" -> out.put(field, propSchema.path("minimum").asDouble(1.0));
                    case "boolean" -> out.put(field, true);
                    case "array" -> {
                        ArrayNode arr = MAPPER.createArrayNode();
                        arr.add("sample");
                        out.set(field, arr);
                    }
                    case "object" -> out.set(field, synthesizeValidSeedObject(rootSpec, propSchema));
                    default -> {
                        String fmt = propSchema.path("format").asText("");
                        if ("email".equalsIgnoreCase(fmt)) {
                            out.put(field, "qa-contract@sentinelx.local");
                        } else if ("uuid".equalsIgnoreCase(fmt)) {
                            out.put(field, "11111111-1111-4111-8111-111111111111");
                        } else {
                            int minLen = Math.max(3, Math.min(propSchema.path("minLength").asInt(4), 16));
                            out.put(field, "sx".repeat((minLen + 1) / 2).substring(0, minLen));
                        }
                    }
                }
            }
        }
        return out;
    }

    public static Map<String, ObjectNode> generateSchemaMutations(JsonNode rootSpec, JsonNode rawSchema) {
        Map<String, ObjectNode> mutations = new LinkedHashMap<>();
        ObjectNode validSeed = synthesizeValidSeedObject(rootSpec, rawSchema);
        if (validSeed.isEmpty()) {
            return mutations;
        }
        JsonNode schema = resolveRef(rootSpec, rawSchema, new LinkedHashSet<>());

        if (schema.has("required") && schema.path("required").isArray() && !schema.path("required").isEmpty()) {
            ObjectNode missingReq = validSeed.deepCopy();
            missingReq.remove(schema.path("required").get(0).asText());
            mutations.put("MISSING_REQUIRED_FIELD", missingReq);
        }

        ObjectNode extraField = validSeed.deepCopy();
        extraField.put("__sentinelxUnexpectedMutationField", "tamper_probe");
        mutations.put("EXTRA_UNEXPECTED_FIELD", extraField);

        JsonNode props = schema.path("properties");
        if (props.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> pIt = props.fields();
            while (pIt.hasNext()) {
                Map.Entry<String, JsonNode> prop = pIt.next();
                String field = prop.getKey();
                JsonNode pSchema = resolveRef(rootSpec, prop.getValue(), new LinkedHashSet<>());
                String type = pSchema.path("type").asText("string");
                if ("integer".equals(type) || "number".equals(type)) {
                    ObjectNode typeCram = validSeed.deepCopy();
                    typeCram.put(field, "invalid_non_numeric_string");
                    mutations.put("TYPE_CRAMMING_" + field, typeCram);
                    if (pSchema.has("minimum")) {
                        ObjectNode belowMin = validSeed.deepCopy();
                        belowMin.put(field, pSchema.path("minimum").asInt() - 100);
                        mutations.put("BOUNDARY_UNDERFLOW_" + field, belowMin);
                    }
                    break;
                } else if ("string".equals(type) && pSchema.has("maxLength")) {
                    ObjectNode overflow = validSeed.deepCopy();
                    int maxL = Math.min(pSchema.path("maxLength").asInt(32), 2048);
                    overflow.put(field, "A".repeat(maxL + 16));
                    mutations.put("BOUNDARY_OVERFLOW_" + field, overflow);
                    break;
                }
            }
        }
        return mutations;
    }

    public static JsonNode resolveRef(JsonNode root, JsonNode candidate, Set<String> visitedRefs) {
        if (candidate == null || candidate.isMissingNode() || !candidate.has("$ref")) {
            return candidate;
        }
        String ref = candidate.path("$ref").asText("");
        if (!ref.startsWith("#/") || !visitedRefs.add(ref)) {
            return candidate;
        }
        String[] segments = ref.substring(2).split("/");
        JsonNode current = root;
        for (String seg : segments) {
            String unescaped = seg.replace("~1", "/").replace("~0", "~");
            current = current.path(unescaped);
            if (current.isMissingNode()) {
                return candidate;
            }
        }
        return resolveRef(root, current, visitedRefs);
    }

    private static boolean matchesType(String type, JsonNode value) {
        return switch (type.toLowerCase(Locale.ROOT)) {
            case "string" -> value.isTextual();
            case "integer" -> value.isIntegralNumber();
            case "number" -> value.isNumber();
            case "boolean" -> value.isBoolean();
            case "array" -> value.isArray();
            case "object" -> value.isObject();
            default -> true;
        };
    }
}
