#!/bin/sh
# umiray (D-173, D-207): постоянный kill switch и автозагрузка защиты не должны
# переживать удаление пакета, иначе машина осталась бы без сети. Также при удалении
# возвращаем нативную службу QD, если её приостановила сессия umiray.
case "$1" in
  remove|purge|0)
    rm -f /etc/systemd/system/multi-user.target.wants/umiray-killswitch.service 2>/dev/null || true
    rm -f /etc/systemd/system/umiray-killswitch.service 2>/dev/null || true
    rm -f /var/lib/umiray/killswitch-boot.nft 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
    nft delete table inet umiray 2>/dev/null || true
    if [ -f /run/umiray/native-qd-owner.json ]; then
      if grep -Eq '"serviceWasActive"[[:space:]]*:[[:space:]]*true|"service_was_active"[[:space:]]*:[[:space:]]*true' /run/umiray/native-qd-owner.json 2>/dev/null; then
        state="$(systemctl show -p UnitFileState --value qd-client.service 2>/dev/null || true)"
        if [ "$state" != "masked" ] && [ "$state" != "masked-runtime" ]; then
          systemctl start qd-client.service 2>/dev/null || true
        fi
      fi
      rm -f /run/umiray/native-qd-owner.json 2>/dev/null || true
    fi
    rm -f /var/lib/umiray/qd 2>/dev/null || true
    rmdir /var/lib/umiray/state-[0-9]* /var/lib/umiray 2>/dev/null || true
    rm -f /etc/polkit-1/rules.d/49-umiray-helper-*.rules 2>/dev/null || true
    rm -f /etc/polkit-1/localauthority/50-local.d/49-umiray-helper-*.pkla 2>/dev/null || true
    ;;
esac
exit 0
