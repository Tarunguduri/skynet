"""Generative-AI threat-analysis module.

GenAI only *explains* the ML/DL output. The prompt contains the model's actual prediction,
confidence and SHAP evidence, and the LLM is told not to invent anything beyond it.
If no API key is set, a deterministic template summary is used (so the pipeline always runs).
"""
import os

SYSTEM_PROMPT = (
    "You are a SOC assistant. Write a short threat summary using ONLY the evidence provided. "
    "Do not invent IPs, CVEs, or attack details that are not in the evidence. "
    "State that the result is a model prediction needing analyst verification. "
    "Structure: Verdict, Key Evidence, Possible Meaning, Suggested Next Checks."
)


def build_evidence(pred_label, prob, top_features):
    lines = [f"Model prediction: {'ATTACK' if pred_label else 'NORMAL'} (confidence {prob:.2%})",
             "Top contributing features (name, scaled value, SHAP impact):"]
    for name, val, sh in top_features:
        direction = "towards attack" if sh > 0 else "towards normal"
        lines.append(f"- {name}: value={val:.3f}, impact={sh:+.3f} ({direction})")
    return "\n".join(lines)


def template_summary(evidence, pred_label, prob):
    verdict = "Potentially malicious" if pred_label else "Likely benign"
    return (f"**Verdict:** {verdict} traffic record (model confidence {prob:.1%}).\n\n"
            f"**Key Evidence:**\n{evidence}\n\n"
            "**Possible Meaning:** The listed features influenced the classifier most. "
            "This is a statistical prediction, not proof of an attack.\n\n"
            "**Suggested Next Checks:** Review the flow's source/destination in firewall logs, "
            "compare with baseline traffic, and verify before any blocking action.")


def generate_summary(pred_label, prob, top_features, model="claude-sonnet-4-5", offline=False):
    evidence = build_evidence(pred_label, prob, top_features)
    key = os.getenv("ANTHROPIC_API_KEY")
    if offline or not key:
        return template_summary(evidence, pred_label, prob), "template"
    try:
        import anthropic
        client = anthropic.Anthropic(api_key=key)
        r = client.messages.create(model=model, max_tokens=500, system=SYSTEM_PROMPT,
                                   messages=[{"role": "user", "content": evidence}])
        return r.content[0].text, "llm"
    except Exception as e:  # network/key problems -> graceful fallback
        return template_summary(evidence, pred_label, prob) + f"\n\n_(LLM unavailable: {e})_", "template"
