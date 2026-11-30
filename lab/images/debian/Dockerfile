# Debian with systemd as PID 1, so lab servers run their services exactly as a VM would.
FROM debian:trixie

ENV container=docker DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        systemd systemd-sysv dbus openssh-server sudo python3 iproute2 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/ssh/ssh_host_* \
    && useradd --create-home --shell /bin/bash ansible \
    && echo 'ansible ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/ansible \
    && chmod 0440 /etc/sudoers.d/ansible \
    && systemctl mask systemd-udevd.service systemd-udevd-kernel.socket \
        systemd-udevd-control.socket getty.target console-getty.service \
        systemd-firstboot.service systemd-networkd-wait-online.service

COPY msp-sysfs-ro.service msp-firstboot.service /etc/systemd/system/
COPY msp-firstboot /usr/local/sbin/msp-firstboot
RUN chmod 0755 /usr/local/sbin/msp-firstboot \
    && systemctl enable msp-sysfs-ro.service msp-firstboot.service ssh.service

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
