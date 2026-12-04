"""R&D-2 metadata scoring cannot invent payload observations."""
from fxapk.network import _rd2_flow_protocol as scorer


def test_original_model_loads_and_missing_metadata_abstains() -> None:
    assert scorer._model() is not None
    assert scorer.classify_metadata(((1, 64),) * 32, "tcp") is None
    assert scorer.classify_metadata(((1, 64), (-1, 128)) * 17, "tcp") is None


def test_unknown_tree_split_keeps_both_possible_scores() -> None:
    tree = {"f": [0, -1, -1], "l": [1, -1, -1], "r": [2, -1, -1],
            "t": [0.5, 0.0, 0.0], "v": [0.0, -0.4, 0.7]}
    assert scorer._bounds(tree, {}) == (-0.4, 0.7)
    assert scorer._bounds(tree, {0: 0.1}) == (-0.4, -0.4)
    assert scorer._bounds(tree, {0: 1.0}) == (0.7, 0.7)

