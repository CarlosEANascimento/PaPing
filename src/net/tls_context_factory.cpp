#include <paping/net/tls_context_factory.hpp>

#include <iostream>
#include <stdexcept>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

namespace paping::net {
    void TlsContextFactory::configure_common_tls13(boost::asio::ssl::context& ctx) {
        // desativa coisa legada que não é tão bom
        ctx.set_options(
            boost::asio::ssl::context::default_workarounds |
            boost::asio::ssl::context::no_sslv2 |
            boost::asio::ssl::context::no_sslv3 |
            boost::asio::ssl::context::no_tlsv1 |
            boost::asio::ssl::context::no_tlsv1_1 |
            boost::asio::ssl::context::no_tlsv1_2 |
            boost::asio::ssl::context::single_dh_use
        );

        // Forca TLS 1.3 como versao minima e unica no OpenSSL
        if (SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_3_VERSION) != 1) {
            throw std::runtime_error("[PKI] Falha ao configurar TLS 1.3 como versao minima no OpenSSL.");
        }

        // [US-23] Fixa tambem a versao maxima em TLS 1.3 (nenhuma negociacao fora de 1.3 e possivel)
        if (SSL_CTX_set_max_proto_version(ctx.native_handle(), TLS1_3_VERSION) != 1) {
            throw std::runtime_error("[PKI] Falha ao configurar TLS 1.3 como versao maxima no OpenSSL.");
        }

        // [US-23] Politica explicita de cipher suites TLS 1.3: somente AEAD (AES-GCM e ChaCha20-Poly1305)
        if (SSL_CTX_set_ciphersuites(ctx.native_handle(), TLS13_ALLOWED_CIPHERSUITES) != 1) {
            throw std::runtime_error("[PKI] Falha ao configurar as cipher suites TLS 1.3 permitidas.");
        }
    }

    TlsAuditReport TlsContextFactory::audit_context(boost::asio::ssl::context& ctx) {
        TlsAuditReport report;
        SSL_CTX* native = ctx.native_handle();
        if (native == nullptr) {
            return report;
        }

        report.min_proto_version = static_cast<int>(SSL_CTX_get_min_proto_version(native));
        report.max_proto_version = static_cast<int>(SSL_CTX_get_max_proto_version(native));

        const auto options = SSL_CTX_get_options(native);
        report.legacy_protocols_disabled =
            (options & SSL_OP_NO_SSLv3) != 0 &&
            (options & SSL_OP_NO_TLSv1) != 0 &&
            (options & SSL_OP_NO_TLSv1_1) != 0 &&
            (options & SSL_OP_NO_TLSv1_2) != 0;

        const int verify_mode = SSL_CTX_get_verify_mode(native);
        report.peer_verification_enabled = (verify_mode & SSL_VERIFY_PEER) != 0;
        report.fail_if_no_peer_cert = (verify_mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT) != 0;

        // Cipher suites efetivamente habilitadas no contexto (filtra as pertencentes ao TLS 1.3)
        const std::string allowed = std::string(":") + TLS13_ALLOWED_CIPHERSUITES + ":";
        bool all_in_policy = true;
        STACK_OF(SSL_CIPHER)* ciphers = SSL_CTX_get_ciphers(native);
        for (int i = 0; ciphers != nullptr && i < sk_SSL_CIPHER_num(ciphers); ++i) {
            const SSL_CIPHER* c = sk_SSL_CIPHER_value(ciphers, i);
            const char* version = SSL_CIPHER_get_version(c);
            if (version != nullptr && std::string(version) == "TLSv1.3") {
                std::string name = SSL_CIPHER_get_name(c);
                report.tls13_ciphersuites.push_back(name);
                if (allowed.find(":" + name + ":") == std::string::npos) {
                    all_in_policy = false;
                }
            }
        }
        report.only_aead_ciphersuites = all_in_policy && !report.tls13_ciphersuites.empty();

        const bool max_ok = (report.max_proto_version == 0 || report.max_proto_version == TLS1_3_VERSION);
        report.tls13_only = report.min_proto_version == TLS1_3_VERSION && max_ok &&
                            report.legacy_protocols_disabled && report.only_aead_ciphersuites;
        return report;
    }

    std::string TlsAuditReport::summary() const {
        std::string out = tls13_only ? "APROVADO" : "REPROVADO";
        out += " | Protocolo: ";
        out += (min_proto_version == TLS1_3_VERSION) ? "TLSv1.3" : "INSEGURO";
        out += " exclusivo | Legados (SSLv3/TLS1.0/1.1/1.2): ";
        out += legacy_protocols_disabled ? "bloqueados" : "PERMITIDOS";
        out += " | mTLS: ";
        out += peer_verification_enabled ? "verificacao de certificado ativa" : "SEM verificacao";
        out += " | Ciphers: ";
        for (std::size_t i = 0; i < tls13_ciphersuites.size(); ++i) {
            if (i > 0) out += ", ";
            out += tls13_ciphersuites[i];
        }
        return out;
    }

    void TlsContextFactory::setup_verify_callback(
        boost::asio::ssl::context& ctx,
        const std::optional<std::string>& expected_cn,
        const std::string& role
    ){
        ctx.set_verify_callback([expected_cn, role](bool preverified, boost::asio::ssl::verify_context& verify_ctx) -> bool{
            X509_STORE_CTX* store_ctx = verify_ctx.native_handle();
            int error = X509_STORE_CTX_get_error(store_ctx);
            int depth = X509_STORE_CTX_get_error_depth(store_ctx);

            if (!preverified) {
                const char* err_str = X509_verify_cert_error_string(error);
                std::cerr << "[mTLS " << role << " Handshake Rejected] Profundidade " << depth
                        << " | Codigo " << error << ": " << (err_str ? err_str : "Erro desconhecido")
                        << std::endl;
                return false;
            }

            X509* cert = X509_STORE_CTX_get_current_cert(store_ctx);

            if (cert != nullptr) {
                char subject_name[256] = {0};
                X509_NAME_oneline(X509_get_subject_name(cert), subject_name, sizeof(subject_name) - 1);

                // Se for o certificado folha (depth == 0) e houver CN esperado, valida
                if (depth == 0 && expected_cn.has_value()) {
                    char cn_buf[256] = {0};
                    int len = X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName, cn_buf, sizeof(cn_buf) - 1);
                    if (len < 0 || std::string(cn_buf) != expected_cn.value()) {
                        std::cerr << "[mTLS " << role << "] Rejeitado: CN nao corresponde ao esperado. Obtido: '"
                                << cn_buf << "', Esperado: '" << expected_cn.value() << "'" << std::endl;
                        return false;
                    }
                }
            }

            return true;
        });
    }

    boost::asio::ssl::context TlsContextFactory::create_server_context(const TlsConfig& config) {
        // Validacao dos caminhos com std::filesystem
        if (!std::filesystem::exists(config.ca_cert_path)) {
            throw std::runtime_error("[PKI Server] CA cert nao encontrado: " + config.ca_cert_path.string());
        }
        if (!std::filesystem::exists(config.cert_path)) {
            throw std::runtime_error("[PKI Server] Certificado do servidor nao encontrado: " + config.cert_path.string());
        }
        if (!std::filesystem::exists(config.key_path)) {
            throw std::runtime_error("[PKI Server] Chave privada do servidor nao encontrada: " + config.key_path.string());
        }

        boost::asio::ssl::context ctx(boost::asio::ssl::context::tlsv13_server);
        configure_common_tls13(ctx);

        // Exigir autenticacao mutua estrita: peer deve enviar cert assinado pela nossa CA
        ctx.set_verify_mode(boost::asio::ssl::verify_peer | boost::asio::ssl::verify_fail_if_no_peer_cert);

        ctx.load_verify_file(config.ca_cert_path.string());
        ctx.use_certificate_chain_file(config.cert_path.string());
        ctx.use_private_key_file(config.key_path.string(), boost::asio::ssl::context::pem);

        setup_verify_callback(ctx, config.expected_cn, "Server");

        return ctx;
    }

    boost::asio::ssl::context TlsContextFactory::create_client_context(const TlsConfig& config) {
        // Validacao dos caminhos com std::filesystem
        if (!std::filesystem::exists(config.ca_cert_path)) {
            throw std::runtime_error("[PKI Client] CA cert nao encontrado: " + config.ca_cert_path.string());
        }
        if (!std::filesystem::exists(config.cert_path)) {
            throw std::runtime_error("[PKI Client] Certificado do cliente nao encontrado: " + config.cert_path.string());
        }
        if (!std::filesystem::exists(config.key_path)) {
            throw std::runtime_error("[PKI Client] Chave privada do cliente nao encontrada: " + config.key_path.string());
        }

        boost::asio::ssl::context ctx(boost::asio::ssl::context::tlsv13_client);
        configure_common_tls13(ctx);

        // Cliente deve verificar o certificado do servidor
        ctx.set_verify_mode(boost::asio::ssl::verify_peer);

        ctx.load_verify_file(config.ca_cert_path.string());
        ctx.use_certificate_chain_file(config.cert_path.string());
        ctx.use_private_key_file(config.key_path.string(), boost::asio::ssl::context::pem);

        setup_verify_callback(ctx, config.expected_cn, "Client");

        return ctx;
    }
}