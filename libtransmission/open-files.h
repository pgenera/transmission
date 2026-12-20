// This file Copyright © Mnemosyne LLC.
// It may be used under GPLv2 (SPDX: GPL-2.0-only), GPLv3 (SPDX: GPL-3.0-only),
// or any future license endorsed by Mnemosyne LLC.
// License text can be found in the licenses/ folder.

#pragma once

#ifndef __TRANSMISSION__
#error only libtransmission should #include this header.
#endif

#include <condition_variable>
#include <cstddef> // for size_t
#include <cstdint> // for uintX_t
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string_view>
#include <utility>

#include "libtransmission/file.h" // tr_sys_file_t
#include "libtransmission/lru-cache.h"
#include "libtransmission/types.h"

// A thread-safe pool of open files that are cached while reading / writing torrents' data.
// Callers using acquire() keep the underlying descriptor alive until Handle is destroyed,
// even if the cache evicts or closes the entry concurrently.
class tr_open_files
{
private:
    struct File
    {
        File(tr_sys_file_t fd, bool writable) noexcept
            : fd_{ fd }
            , writable_{ writable }
        {
        }
        File(File const&) = delete;
        File& operator=(File const&) = delete;
        File(File&&) = delete;
        File& operator=(File&&) = delete;
        ~File();

        tr_sys_file_t fd_ = TR_BAD_SYS_FILE;
        bool writable_ = false;
    };

public:
    class Handle
    {
    public:
        Handle() noexcept = default;
        explicit Handle(std::shared_ptr<File> file) noexcept
            : file_{ std::move(file) }
        {
        }

        [[nodiscard]] explicit operator bool() const noexcept
        {
            return file_ != nullptr && file_->fd_ != TR_BAD_SYS_FILE;
        }

        [[nodiscard]] tr_sys_file_t fd() const noexcept
        {
            return file_ != nullptr ? file_->fd_ : TR_BAD_SYS_FILE;
        }

        [[nodiscard]] tr_sys_file_t operator*() const noexcept
        {
            return fd();
        }

    private:
        std::shared_ptr<File> file_;
    };

    [[nodiscard]] Handle acquire(tr_torrent_id_t tor_id, tr_file_index_t file_num, bool writable);

    [[nodiscard]] Handle acquire(
        tr_torrent_id_t tor_id,
        tr_file_index_t file_num,
        bool writable,
        std::string_view filename,
        tr_file_preallocation allocation,
        uint64_t file_size,
        bool* created = nullptr);

    [[nodiscard]] std::optional<tr_sys_file_t> get(tr_torrent_id_t tor_id, tr_file_index_t file_num, bool writable);

    [[nodiscard]] std::optional<tr_sys_file_t> get(
        tr_torrent_id_t tor_id,
        tr_file_index_t file_num,
        bool writable,
        std::string_view filename,
        tr_file_preallocation allocation,
        uint64_t file_size);

    void close_all();
    void close_torrent(tr_torrent_id_t tor_id);
    void close_file(tr_torrent_id_t tor_id, tr_file_index_t file_num);

private:
    using Key = std::pair<tr_torrent_id_t, tr_file_index_t>;

    [[nodiscard]] static Key make_key(tr_torrent_id_t tor_id, tr_file_index_t file_num) noexcept
    {
        return std::make_pair(tor_id, file_num);
    }

    static constexpr size_t MaxOpenFiles = 64U;

    std::mutex mutex_;
    std::condition_variable opening_cv_;
    std::set<Key> opening_;
    tr_lru_cache<Key, std::shared_ptr<File>, MaxOpenFiles> pool_;
};
