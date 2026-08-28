import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

def generate_key() :
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def save_pem(filename, data) :
    with open(filename, "wb") as f:
        f.write(data)

# gerar chave e certificado da CA raiz
ca_key = generate_key()
ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LAN-CA")])
ca_cert = (
    x509.CertificateBuilder()
    .subject_name(ca_subject)
    .issuer_name(ca_subject)
    .public_key(ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
    .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(ca_key, hashes.SHA256)
)

save_pem("ca.crt", ca_cert.public_bytes(serialization.Encoding.PEM))

# função pra gerar e assinar os certificados dos nós
def issue_node_cert(common_name, prefix) :
    node_key = generate_key()
    node_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

    node_cert = (
        x509.CertificateBuilder()
        .subject_name(node_subject)
        .issuer_name(ca_cert.subject)
        .public_key(node_key.public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
        .sign(ca_key, hashes.SHA256)
    )

    save_pem(
        f"{prefix}.key", node_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        )
    )

    save_pem(f"{prefix}.crt", node_cert.public_bytes(serialization.Encoding.PEM))

# gerar para ambos server e client
issue_node_cert("server", "server")
issue_node_cert("client", "client")

print("[+] ca.crt, server.key, server.crt, client.key & client.crt -> successfully generated")