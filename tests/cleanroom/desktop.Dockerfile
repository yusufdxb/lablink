# A fresh Ubuntu "desktop user" machine for the LabLink clean-room test:
# systemd (so `systemctl --user` works), a normal user with no Rust, no
# LabLink and no SSH client. Xvfb/xdotool/xwd only drive and capture the GUI.
ARG BASE=ubuntu:24.04
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
COPY apt-retry /usr/local/bin/
RUN apt-retry --no-install-recommends \
        systemd systemd-sysv dbus dbus-user-session sudo bash-completion \
        ca-certificates iproute2 iputils-ping procps xvfb xdotool x11-apps libgl1-mesa-dri \
    && rm -rf /var/lib/apt/lists/* \
    && (userdel -r ubuntu 2>/dev/null || true) \
    && useradd -m -u 1000 -s /bin/bash tester \
    && mkdir -p /var/lib/systemd/linger && touch /var/lib/systemd/linger/tester \
    && (systemctl mask getty.target console-getty.service 2>/dev/null || true) \
    # Its kernel is the real computer's: in a privileged container these would
    # replace that computer's own list of foreign program formats (binfmt_misc).
    && ln -sf /dev/null /etc/systemd/system/systemd-binfmt.service \
    && ln -sf /dev/null /etc/systemd/system/proc-sys-fs-binfmt_misc.automount \
    && ln -sf /dev/null /etc/systemd/system/proc-sys-fs-binfmt_misc.mount
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
