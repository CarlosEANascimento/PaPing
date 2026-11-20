#!/usr/bin/env bash
# ==============================================================================
# [US-13] Script de configuracao de inicializacao automatica no boot (Linux/systemd)
#
# Uso:
#   ./scripts/install_systemd_service.sh --dry-run      # Simula e valida sem alterar o sistema
#   sudo ./scripts/install_systemd_service.sh --install # Instala e habilita no boot (systemctl enable)
#   sudo ./scripts/install_systemd_service.sh --uninstall
#   ./scripts/install_systemd_service.sh --status
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SERVICE_NAME="paping.service"
SERVICE_TEMPLATE="${SCRIPT_DIR}/${SERVICE_NAME}"
INSTALL_DIR="/opt/paping"
SYSTEMD_DEST="/etc/systemd/system/${SERVICE_NAME}"
PORT="8443"
ACTION="install"

usage() {
    echo "Uso: $0 [--install | --uninstall | --dry-run | --status] [--port <porta>]"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --install)
            ACTION="install"
            shift
            ;;
        --uninstall)
            ACTION="uninstall"
            shift
            ;;
        --dry-run)
            ACTION="dry-run"
            shift
            ;;
        --status)
            ACTION="status"
            shift
            ;;
        --port)
            PORT="${2:-8443}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[ERRO] Opcao desconhecida: $1" >&2
            usage
            exit 1
            ;;
    esac
done

BIN_SRC="${PROJECT_ROOT}/build/paping"
CERTS_SRC="${PROJECT_ROOT}/tests/fixtures/certs"

if [[ "${ACTION}" == "status" ]]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl status "${SERVICE_NAME}" --no-pager || true
    else
        echo "[AVISO] systemctl nao encontrado neste ambiente."
    fi
    exit 0
fi

if [[ "${ACTION}" == "uninstall" ]]; then
    if [[ "${EUID}" -ne 0 ]]; then
        echo "[ERRO] Execute com sudo para desinstalar o servico systemd." >&2
        exit 1
    fi
    echo "[*] Desabilitando e removendo ${SERVICE_NAME}..."
    systemctl disable --now "${SERVICE_NAME}" 2>/dev/null || true
    rm -f "${SYSTEMD_DEST}"
    systemctl daemon-reload
    echo "[OK] Servico ${SERVICE_NAME} removido da inicializacao automatica."
    exit 0
fi

if [[ ! -f "${SERVICE_TEMPLATE}" ]]; then
    echo "[ERRO] Arquivo de unidade nao encontrado: ${SERVICE_TEMPLATE}" >&2
    exit 1
fi

if [[ ! -x "${BIN_SRC}" ]]; then
    echo "[AVISO] Binario ${BIN_SRC} nao encontrado. Compile o projeto antes com 'make'."
fi

ARCH="$(uname -m)"
echo "[*] Arquitetura detectada : ${ARCH}"
echo "[*] Template systemd      : ${SERVICE_TEMPLATE}"
echo "[*] Porta configurada     : ${PORT}"

if [[ "${ACTION}" == "dry-run" ]]; then
    echo "[DRY-RUN] Validando configuracao de boot automatico (Linux/systemd)..."
    echo "[DRY-RUN] Conteudo da unidade ${SERVICE_NAME}:"
    echo "------------------------------------------------------------"
    sed "s/--port 8443/--port ${PORT}/g" "${SERVICE_TEMPLATE}"
    echo "------------------------------------------------------------"
    if command -v systemd-analyze >/dev/null 2>&1; then
        echo "[DRY-RUN] Verificando sintaxe com systemd-analyze..."
        systemd-analyze verify "${SERVICE_TEMPLATE}" 2>&1 || true
    fi
    echo "[DRY-RUN] Comandos que seriam executados na instalacao real:"
    echo "  1. install -d ${INSTALL_DIR} ${INSTALL_DIR}/certs"
    echo "  2. install -m 755 ${BIN_SRC} ${INSTALL_DIR}/paping"
    echo "  3. cp ${CERTS_SRC}/*.crt ${CERTS_SRC}/*.key ${INSTALL_DIR}/certs/"
    echo "  4. install -m 644 ${SERVICE_TEMPLATE} ${SYSTEMD_DEST}"
    echo "  5. systemctl daemon-reload && systemctl enable --now ${SERVICE_NAME}"
    echo "[OK] Validacao de script de boot concluida com sucesso."
    exit 0
fi

# Instalacao real
if [[ "${EUID}" -ne 0 ]]; then
    echo "[ERRO] Execute com sudo para instalar o servico no boot do Linux." >&2
    exit 1
fi

if [[ ! -x "${BIN_SRC}" ]]; then
    echo "[ERRO] Binario ${BIN_SRC} nao encontrado. Execute 'make' primeiro." >&2
    exit 1
fi

echo "[*] Instalando PaPing em ${INSTALL_DIR}..."
install -d -m 755 "${INSTALL_DIR}" "${INSTALL_DIR}/certs"
install -m 755 "${BIN_SRC}" "${INSTALL_DIR}/paping"

if [[ -f "${CERTS_SRC}/ca.crt" ]]; then
    install -m 644 "${CERTS_SRC}/ca.crt" "${CERTS_SRC}/server.crt" "${CERTS_SRC}/client.crt" "${INSTALL_DIR}/certs/"
    install -m 600 "${CERTS_SRC}/server.key" "${CERTS_SRC}/client.key" "${INSTALL_DIR}/certs/"
fi

sed "s/--port 8443/--port ${PORT}/g" "${SERVICE_TEMPLATE}" > "${SYSTEMD_DEST}"
chmod 644 "${SYSTEMD_DEST}"

echo "[*] Recarregando systemd e habilitando ${SERVICE_NAME} no boot..."
systemctl daemon-reload
systemctl enable --now "${SERVICE_NAME}"

echo "[OK] Servico ${SERVICE_NAME} configurado para iniciar automaticamente no boot!"
systemctl is-enabled "${SERVICE_NAME}"
