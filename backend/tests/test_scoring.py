from app.services.scoring import WeightedResponse, compute_weighted_score, maturity_level


def test_all_controls_met_scores_100():
    responses = [WeightedResponse(weight=w, status=1.0) for w in [5, 4, 3]]
    assert compute_weighted_score(responses) == 100.0


def test_partial_controls_weighted_correctly():
    responses = [
        WeightedResponse(weight=5, status=1.0),
        WeightedResponse(weight=5, status=0.0),
    ]
    assert compute_weighted_score(responses) == 50.0


def test_zero_controls_answered_scores_0():
    assert compute_weighted_score([]) == 0.0


def test_all_partial_scores_50():
    responses = [WeightedResponse(weight=w, status=0.5) for w in [1, 3, 7]]
    assert compute_weighted_score(responses) == 50.0


def test_maturity_boundaries():
    assert maturity_level(20) == "Initial"
    assert maturity_level(21) == "Developing"
    assert maturity_level(40) == "Developing"
    assert maturity_level(41) == "Defined"
    assert maturity_level(60) == "Defined"
    assert maturity_level(61) == "Managed"
    assert maturity_level(80) == "Managed"
    assert maturity_level(81) == "Optimized"

