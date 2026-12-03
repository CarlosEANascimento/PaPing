#pragma once

#include <string>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <boost/asio/ip/address.hpp>
#include <nlohmann/json.hpp>

namespace paping::common {

    /**
     * @brief [US-03] Localiza o arquivo aliases.json no diretorio de execucao ou diretorios pais.
     */
    inline std::filesystem::path find_aliases_file(const std::string& filename = "aliases.json") {
        namespace fs = std::filesystem;
        fs::path p = filename;
        if (fs::exists(p)) {
            return p;
        }

        fs::path base = fs::current_path();
        while (base.has_parent_path() && base != base.parent_path()) {
            fs::path candidate = base / filename;
            if (fs::exists(candidate)) {
                return candidate;
            }
            base = base.parent_path();
        }
        return filename;
    }

    /**
     * @brief [US-03] Verifica se uma string e um endereco IP valido (IPv4 ou IPv6).
     */
    inline bool is_valid_ip_address(const std::string& target) noexcept {
        boost::system::error_code ec;
        boost::asio::ip::make_address(target, ec);
        return !ec;
    }

    /**
     * @brief [US-03] Resolve um alias de maquina/dispositivo para o seu IP real atraves do aliases.json.
     * Se o alvo informado ja for um IP valido, retorna-o diretamente.
     * Se for um nome (ex: "Lap", "NAS"), busca no JSON e retorna o IP mapeado.
     */
    inline std::string resolve_alias_or_ip(
        const std::string& target,
        const std::string& aliases_file = "aliases.json",
        bool silent = false
    ) {
        std::string trimmed = target;
        trimmed.erase(0, trimmed.find_first_not_of(" \t\r\n"));
        auto last = trimmed.find_last_not_of(" \t\r\n");
        if (last != std::string::npos) {
            trimmed.erase(last + 1);
        }

        if (trimmed.empty()) {
            return trimmed;
        }

        // 1. Se ja e um IP valido, nao precisa consultar o JSON
        if (is_valid_ip_address(trimmed)) {
            return trimmed;
        }

        // 2. Busca e leitura do aliases.json
        auto path = find_aliases_file(aliases_file);
        if (!std::filesystem::exists(path)) {
            if (!silent) {
                std::cerr << "[US-03 Alias] Arquivo '" << aliases_file 
                          << "' nao encontrado. Utilizando alvo '" << trimmed << "' diretamente como hostname." << std::endl;
            }
            return trimmed;
        }

        try {
            std::ifstream file(path);
            if (!file.is_open()) {
                if (!silent) {
                    std::cerr << "[US-03 Alias] Nao foi possivel abrir '" << path.string() 
                              << "'. Utilizando alvo '" << trimmed << "'." << std::endl;
                }
                return trimmed;
            }

            nlohmann::json j;
            file >> j;

            if (j.is_object() && j.contains(trimmed) && j[trimmed].is_string()) {
                std::string resolved_ip = j[trimmed].get<std::string>();
                if (!silent) {
                    std::cout << "[US-03 Alias] Nome '" << trimmed 
                              << "' mapeado com sucesso para o IP: " << resolved_ip 
                              << " (fonte: " << path.filename().string() << ")" << std::endl;
                }
                return resolved_ip;
            }

            if (!silent) {
                std::cerr << "[US-03 Alias] Alias '" << trimmed 
                          << "' nao cadastrado em " << path.filename().string() 
                          << ". Tentando conexao direta por hostname." << std::endl;
            }
        } catch (const std::exception& e) {
            if (!silent) {
                std::cerr << "[US-03 Alias] Falha ao processar " << path.string() 
                          << " (" << e.what() << "). Utilizando alvo '" << trimmed << "'." << std::endl;
            }
        }

        return trimmed;
    }

} // namespace paping::common
