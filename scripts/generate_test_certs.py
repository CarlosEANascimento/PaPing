"""
gera keys para testar a validação do mTLS

ca -> autoridade certificadora | valida as keys

certificados:
    ca.crt / ca.key -> certificador privado confiável na rede
    server.crt / server.key -> certificado TLS do servidor (assinado pelo CA)
    client.crt / client.key -> certificado TLS do cliente

    para testes:
        rogue_ca.crt / rogue_ca.key -> certificador de um invasor
        rogue.crt / rogue.key
"""

import os
import sys
import subprocess
import argparse
from pathlib import Path

def run_cmd(cmd, description) :
    print(f"[*] {description}")

    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    if (result.returncode != 0) :
        print(f"[ERRO] Falha ao executar: {' '.join(cmd)}")
        print(result.stderr)
        sys.exit(result.returncode)

def generate_certs(out_dir: Path) :
    out_dir.mkdir(parents=True, exist_ok=True)
    openssl = "openssl"

    print(f"==> Gerando os certificados de teste em: {out_dir.resolve()}")

    # setando e criando a ca
    ca_key = out_dir / "ca.key"
    ca_crt = out_dir / "ca.crt"

    run_cmd(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "365",
         "-subj", "/C=BR/O=PaPing LAN/CN=PaPing Test CA"],
        "Gerando CA Privada Confiavel (ca.crt / ca.key)"
    )

    # TLS do servidor
    server_key = out_dir / "server.key"
    server_csr = out_dir / "server.csr"
    server_crt = out_dir / "server.crt"
    server_ext = out_dir / "server.ext"
    server_ext.write_text(
        "subjectAltName = @alt_names\n"
        "[alt_names]\n"
        "DNS.1 = localhost\n"
        "IP.1 = 127.0.0.1\n"
        "IP.2 = ::1\n"
    )

    run_cmd(
        [openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(server_key), "-out", str(server_csr),
         "-subj", "/C=BR/O=PaPing LAN/CN=localhost"],
        "Gerando requisicao e chave do Servidor"
    )

    run_cmd(
        [openssl, "x509", "-req", "-in", str(server_csr),
         "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
         "-out", str(server_crt), "-days", "365",
         "-extfile", str(server_ext)],
        "Assinando certificado do Servidor com a CA Confiavel"
    )

    # TLS do cliente LEGITÍMO
    client_key = out_dir / "client.key"
    client_csr = out_dir / "client.csr"
    client_crt = out_dir / "client.crt"
    client_ext = out_dir / "client.ext"
    client_ext.write_text(
        "basicConstraints = CA:FALSE\n"
        "keyUsage = digitalSignature, keyEncipherment\n"
        "extendedKeyUsage = clientAuth\n"
    )

    run_cmd(
        [openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(client_key), "-out", str(client_csr),
         "-subj", "/C=BR/O=PaPing LAN/CN=legit-client"],
        "Gerando requisicao e chave do Cliente legitimo"
    )

    run_cmd(
        [openssl, "x509", "-req", "-in", str(client_csr),
         "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
         "-out", str(client_crt), "-days", "365",
         "-extfile", str(client_ext)],
        "Assinando certificado do Cliente legitimo com a CA Confiavel"
    )

    # TLS do cliente INVASOR
    rogue_ca_key = out_dir / "rogue_ca.key"
    rogue_ca_crt = out_dir / "rogue_ca.crt"
    run_cmd(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(rogue_ca_key), "-out", str(rogue_ca_crt), "-days", "365",
         "-subj", "/C=XX/O=Attacker Org/CN=Rogue Malicious CA"],
        "Gerando CA Invasora (rogue_ca.crt / rogue_ca.key)"
    )

    # certificado Invasor assinado pela Rogue CA
    rogue_key = out_dir / "rogue.key"
    rogue_csr = out_dir / "rogue.csr"
    rogue_crt = out_dir / "rogue.crt"

    run_cmd(
        [openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(rogue_key), "-out", str(rogue_csr),
         "-subj", "/C=XX/O=Attacker Org/CN=intruder-node"],
        "Gerando requisicao e chave do Intruso"
    )

    run_cmd(
        [openssl, "x509", "-req", "-in", str(rogue_csr),
         "-CA", str(rogue_ca_crt), "-CAkey", str(rogue_ca_key), "-CAcreateserial",
         "-out", str(rogue_crt), "-days", "365"],
        "Assinando certificado do Intruso com a Rogue CA"
    )

    # limpeza dos arquivos temporários
    for ext_file in out_dir.glob("*.csr"):
        ext_file.unlink(missing_ok=True)
    for ext_file in out_dir.glob("*.ext"):
        ext_file.unlink(missing_ok=True)
    for ext_file in out_dir.glob("*.srl"):
        ext_file.unlink(missing_ok=True)

    print("[+] Todos os certificados foram gerados com sucesso!")

def main():
    parser = argparse.ArgumentParser(description="Gerador de Certificados de Teste mTLS para PaPing")
    default_dir = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "certs"
    parser.add_argument("--out-dir", type=Path, default=default_dir,
                        help=f"Diretorio de destino (padrao: {default_dir})")
    args = parser.parse_args()
    generate_certs(args.out_dir)

if __name__ == "__main__":
    main()