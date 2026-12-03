#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>
#include <string>
#include <bit>
#include <cstring>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <strings.h>
#endif

namespace paping::common {
    /**
    * @brief Limpeza de memória.
    * no windows     | com SecureZeroMemory
    * no linux\posix | com explicit_bzero
    */

    inline void secure_memzero (void* ptr, std::size_t size) noexcept {
        if (ptr == nullptr || size == 0) return;

        #if defined(_WIN32)
            SecureZeroMemory(ptr, size);
        #elif defined(__linux__)
            explicit_bzero(ptr, size);
        #else
            // caso tente apagar um dado que ainta está em uso
            volatile unsigned char* volatile_ptr = static_cast<volatile unsigned char*>(ptr);
            while (size--) *volatile_ptr++ = 0;
        #endif
    }

    /**
     * @brief Uso de Buffer RAII pra guardar as mensagens
     * não requer gerenciamento a fundo; zera os dados com secure_memzero
     */

    class SecureBuffer {
    public:
        SecureBuffer() = default;

        explicit SecureBuffer(std::size_t size) : data_(size, 0) {}

        SecureBuffer(const void* src, std::size_t size) {
            if (src != nullptr && size > 0) {
                data_.resize(size);
                std::memcpy(data_.data(), src, size);
            }
        }

        // destrutor = executa quando a classe é encerrada
        ~SecureBuffer() noexcept {
            clean();
        }

        SecureBuffer(SecureBuffer && other) noexcept : data_(std::move(other.data_)) {}

        SecureBuffer& operator = (const SecureBuffer& other) {
            if (this != &other) {
                clean();
                data_ = other.data_;
            }

            return *this;
        }

        void resize(std::size_t new_size) {
            if (new_size == data_.size()) {
                return;
            }
            if (new_size < data_.size()) {
                secure_memzero(data_.data() + new_size, data_.size() - new_size);
                data_.resize(new_size);
                return;
            }
            if (new_size > data_.capacity()) {
                std::vector<std::uint8_t> next(new_size, 0);
                if (!data_.empty()) {
                    std::memcpy(next.data(), data_.data(), data_.size());
                    clean();
                }
                data_.swap(next);
            } else {
                data_.resize(new_size, 0);
            }
        }

        void clean() noexcept {
            if (!data_.empty()) {
                secure_memzero(data_.data(), data_.size());
            }
        }

        [[nodiscard]] std::uint8_t* data() noexcept { return data_.data(); } 
        [[nodiscard]] const std::uint8_t* data() const noexcept { return data_.data(); }
        [[nodiscard]] std::size_t size() const noexcept { return data_.size(); }
        [[nodiscard]] bool empty() const noexcept { return data_.empty(); }

        [[nodiscard]] std::string as_string() const {
            return std::string(reinterpret_cast<const char*>(data_.data()), data_.size());
        }

    private:
        std::vector<std::uint8_t> data_;
    };

    /**
     * @brief Converte uint16_t para Network Byte Order (Big Endian)
     */
    inline std::uint16_t host_to_network16(std::uint16_t val) noexcept {
        if constexpr (std::endian::native == std::endian::big) {
            return val;
        } else {
            return static_cast<std::uint16_t>(((val & 0xFF00U) >> 8) |
                                              ((val & 0x00FFU) << 8));
        }
    }

    inline std::uint16_t network_to_host16(std::uint16_t val) noexcept {
        return host_to_network16(val);
    }

    /**
     * @brief Converte uint32_t para Network Byte Order (Big Endian) usando C++20 <bit>
     */
    inline std::uint32_t host_to_network32(std::uint32_t val) noexcept {
        if constexpr (std::endian::native == std::endian::big) {
            return val;
        } else {
            return ((val & 0xFF000000U) >> 24) |
                ((val & 0x00FF0000U) >> 8)  |
                ((val & 0x0000FF00U) << 8)  |
                ((val & 0x000000FFU) << 24);
        }
    }

    /**
     * @brief Converte uint32_t de Network Byte Order para Host Byte Order usando C++20 <bit>
     */
    inline std::uint32_t network_to_host32(std::uint32_t val) noexcept {
        return host_to_network32(val);
    }

    /**
     * @brief Converte uint64_t para Network Byte Order (Big Endian) para suportar arquivos sem limite de tamanho
     */
    inline std::uint64_t host_to_network64(std::uint64_t val) noexcept {
        if constexpr (std::endian::native == std::endian::big) {
            return val;
        } else {
            return ((val & 0xFF00000000000000ULL) >> 56) |
                   ((val & 0x00FF000000000000ULL) >> 40) |
                   ((val & 0x0000FF0000000000ULL) >> 24) |
                   ((val & 0x000000FF00000000ULL) >> 8)  |
                   ((val & 0x00000000FF000000ULL) << 8)  |
                   ((val & 0x0000000000FF0000ULL) << 24) |
                   ((val & 0x000000000000FF00ULL) << 40) |
                   ((val & 0x00000000000000FFULL) << 56);
        }
    }

    inline std::uint64_t network_to_host64(std::uint64_t val) noexcept {
        return host_to_network64(val);
    }
}