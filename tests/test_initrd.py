"""Unit tests for initrd /etc OverlayFS unit injection."""

import os
from pathlib import Path

from fstools.initrd import inject_etc_overlay_units


def test_inject_etc_overlay_units(tmp_path: Path):
    inject_etc_overlay_units(str(tmp_path))

    tmpfiles_conf = tmp_path / "etc/freeside/initrd-etc-overlay.conf"
    assert tmpfiles_conf.is_file()
    conf_text = tmpfiles_conf.read_text()
    assert "d /sysroot/var/lib/freeside/mutable-etc 0755 root root - -" in conf_text
    assert "d /sysroot/var/lib/freeside/etc-work 0700 root root - -" in conf_text

    # Must not be placed under /etc/tmpfiles.d/ where early initrd tmpfiles would run it
    assert not (tmp_path / "etc/tmpfiles.d").exists()

    systemd_sys = tmp_path / "etc/systemd/system"
    svc_file = systemd_sys / "freeside-initrd-etc-overlay.service"
    assert svc_file.is_file()

    svc_text = svc_file.read_text()
    assert "ConditionKernelCommandLine=!freeside.live" in svc_text
    assert "After=sysroot.mount" in svc_text
    assert "Before=initrd-fs.target" in svc_text
    assert (
        "ExecStart=/usr/bin/mount -t btrfs -o subvol=@var,compress=zstd:3 "
        "/dev/disk/by-label/freeside_system /sysroot/var"
    ) in svc_text
    conf_text = (tmp_path / "etc/freeside/initrd-etc-overlay.conf").read_text()
    assert "R /sysroot/var/lib/freeside/etc-work/index - - - - -" in conf_text

    assert "ExecStart=/usr/bin/systemd-tmpfiles --create --remove /etc/freeside/initrd-etc-overlay.conf" in svc_text
    assert "/usr/bin/rm" not in svc_text
    assert (
        "ExecStart=/usr/bin/mount -t overlay overlay -o "
        "lowerdir=/sysroot/usr/share/freeside/etc,"
        "upperdir=/sysroot/var/lib/freeside/mutable-etc,"
        "workdir=/sysroot/var/lib/freeside/etc-work,redirect_dir=on,index=off,xino=on /sysroot/etc"
    ) in svc_text

    # Ensure no .mount units are created (which would synthesize implicit .device waits)
    assert not (systemd_sys / "sysroot-var.mount").exists()
    assert not (systemd_sys / "sysroot-etc.mount").exists()

    link = systemd_sys / "initrd-fs.target.wants/freeside-initrd-etc-overlay.service"
    assert link.is_symlink()
    assert os.readlink(link) == "../freeside-initrd-etc-overlay.service"
