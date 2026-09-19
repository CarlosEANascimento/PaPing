#pragma once

#include <filesystem>
#include <string>
#include <optional>
#include <boost/asio/ssl.hpp>

namespace paping::net{
    struct TlsConfig {
        std::filesystem::path ca_cert_path;     // Caminho da CA privada confiavel
        std::filesystem::path cert_path;        // Certificado da entidade (server ou client)
        std::filesystem::path key_path;         // Chave privada da entidade
        std::optional<std::string> expected_cn; // Opcional: Validacao adicional de CN
    };

    class TlsContextFactory {
    public:
        /**
         * @brief Cria e configura o boost::asio::ssl::context para modo SERVER mTLS estrito.
         * Exige TLS 1.3, verify_peer | verify_fail_if_no_peer_cert e ancora estrita na CA privada.
         */
        static boost::asio::ssl::context create_server_context(const TlsConfig& config);

        /**
         * @brief Cria e configura o boost::asio::ssl::context para modo CLIENT mTLS estrito.
         * Exige TLS 1.3, verify_peer, autenticacao mutua com cert/key e ancora estrita na CA privada.
         */
        static boost::asio::ssl::context create_client_context(const TlsConfig& config);

    private:
        static void configure_common_tls13(boost::asio::ssl::context& ctx);
        static void setup_verify_callback(boost::asio::ssl::context& ctx,
            const std::optional<std::string>& expected_cn,
            const std::string& role);
        
    };
} //namespace paping::net