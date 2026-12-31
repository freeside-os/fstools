"""Unit tests for live image serial console environment configuration."""

from pathlib import Path
from unittest.mock import patch

from fstools.image import _add_live_user


def test_add_live_user_serial_getty_truecolor_env(tmp_path: Path):
    target_etc = tmp_path / "etc"
    target_etc.mkdir()
    (target_etc / "passwd").write_text("")
    (target_etc / "shadow").write_text("")
    (target_etc / "group").write_text("wheel:x:10:\n")
    (target_etc / "shells").write_text("/usr/bin/bash\n")

    with patch("fstools.image.os.chown"):
        _add_live_user(str(tmp_path), str(target_etc))

    autologin = target_etc / "systemd/system/serial-getty@ttyS0.service.d/autologin.conf"
    assert autologin.is_file()
    content = autologin.read_text()
    assert "Environment=TERM=xterm-256color\n" in content
    assert "Environment=COLORTERM=truecolor\n" in content
    assert "Environment=TERM=linux\n" not in content
