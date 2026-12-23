#!/usr/bin/env python3
# Fase 6B: el ManifestTest mira el manifiesto fuente, pero una libreria
# puede colar permisos o componentes exportados al fusionar. Este script
# mira el manifiesto fusionado de verdad, con la misma lista permitida.
# Si sale algo nuebo, CI falla asta k se rebise y se añada a proposito.
import sys
import xml.etree.ElementTree as ET

ANDROID = "{http://schemas.android.com/apk/res/android}"

PERMISOS_PERMITIDOS = {
    "INTERNET", "ACCESS_NETWORK_STATE", "FOREGROUND_SERVICE",
    "FOREGROUND_SERVICE_SPECIAL_USE", "FOREGROUND_SERVICE_CONNECTED_DEVICE",
    "POST_NOTIFICATIONS", "RECEIVE_BOOT_COMPLETED",
    "BLUETOOTH", "BLUETOOTH_ADMIN", "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION", "BLUETOOTH_SCAN", "BLUETOOTH_ADVERTISE",
    "BLUETOOTH_CONNECT",
    # Escaner QR de ZXing; declarado a proposito en el manifiesto fuente.
    "CAMERA",
    # Lo añade androidx.core para receivers no exportados; es de la propia app.
    "org.nexus.p2p.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
}

EXPORTADOS_PERMITIDOS = {
    "org.nexus.p2p.MainActivity",
    "org.nexus.p2p.BootReceiver",
    # De androidx.profileinstaller (transitiva de androidx.core): exportado
    # pero protegido con el permiso DUMP, solo el sistema puede llamarlo.
    "androidx.profileinstaller.ProfileInstallReceiver",
}


def main(path):
    root = ET.parse(path).getroot()
    permisos = set()
    for el in root.iter("uses-permission"):
        name = el.get(ANDROID + "name", "")
        permisos.add(name.removeprefix("android.permission."))
    exportados = set()
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for el in root.iter(tag):
            if el.get(ANDROID + "exported") == "true":
                exportados.add(el.get(ANDROID + "name", ""))
    # La camara es solo pal escaner QR: si una libreria la marca como
    # obligatoria al fusionar, los aparatos sin camara se quedan sin app.
    features = {}
    for el in root.iter("uses-feature"):
        features[el.get(ANDROID + "name", "")] = el.get(ANDROID + "required", "true")
    print("Permisos en el manifiesto fusionado:", sorted(permisos))
    print("Componentes exportados:", sorted(exportados))
    print("Features en el manifiesto fusionado:", features)
    fallos = []
    for feature in ("android.hardware.camera", "android.hardware.camera.autofocus"):
        if features.get(feature) != "false":
            fallos.append(f"Feature {feature} debe ir required=false, va {features.get(feature)!r}")
    if permisos - PERMISOS_PERMITIDOS:
        fallos.append(f"Permisos fuera de la lista: {sorted(permisos - PERMISOS_PERMITIDOS)}")
    if exportados - EXPORTADOS_PERMITIDOS:
        fallos.append(f"Exportados fuera de la lista: {sorted(exportados - EXPORTADOS_PERMITIDOS)}")
    if fallos:
        print("\n".join(fallos), file=sys.stderr)
        return 1
    print("Manifiesto fusionado OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
