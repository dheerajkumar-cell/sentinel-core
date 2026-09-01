from pathlib import Path

from app.application.services.screenshot_store import (
    listed_screenshot_paths,
    resolve_screenshot_file,
)


def test_lists_relative_screenshot_paths():
    result = {
        "assets": [
            {
                "screenshots": [
                    {"path": "app.example.com/shot.jpeg"},
                    {"path": None},
                ]
            }
        ]
    }
    assert listed_screenshot_paths(result) == {"app.example.com/shot.jpeg"}


def test_resolve_rejects_unknown_and_traversal(tmp_path: Path):
    shot = tmp_path / "app.example.com"
    shot.mkdir()
    image = shot / "shot.jpeg"
    image.write_bytes(b"jpeg")
    (tmp_path / "secret.bin").write_bytes(b"nope")
    result = {"assets": [{"screenshots": [{"path": "app.example.com/shot.jpeg"}]}]}

    assert resolve_screenshot_file(tmp_path, result, "app.example.com/shot.jpeg") == image.resolve()
    assert resolve_screenshot_file(tmp_path, result, "secret.bin") is None
    assert resolve_screenshot_file(tmp_path, result, "../secret.bin") is None
    assert resolve_screenshot_file(tmp_path, result, "missing.jpeg") is None
