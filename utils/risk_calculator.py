def hybrid_risk_score(ml_prob, rule_score, image_risk, brand_flag, url_count):
    """Weighted combination producing final score 0.0-1.0
    Weights (tunable): ml 50%, rule 20%, image 20%, brand 5%, url 5%
    """
    w_ml = 0.5
    w_rule = 0.2
    w_image = 0.2
    w_brand = 0.05
    w_url = 0.05

    score = (ml_prob * w_ml) + (rule_score * w_rule) + (image_risk * w_image)
    if brand_flag:
        score += w_brand
    score += min(0.2, url_count * w_url)
    return min(1.0, round(score, 3))


def risk_label(score):
    if score >= 0.85:
        return 'Critical'
    if score >= 0.66:
        return 'High'
    if score >= 0.4:
        return 'Medium'
    return 'Low'
