// This file Copyright © Mnemosyne LLC.
// It may be used under GPLv2 (SPDX: GPL-2.0-only), GPLv3 (SPDX: GPL-3.0-only),
// or any future license endorsed by Mnemosyne LLC.
// License text can be found in the licenses/ folder.

#include <algorithm> // std::min
#include <array>
#include <cstdint> // uint8_t, uint64_t
#include <span>
#include <string_view>
#include <utility>

#include <fmt/format.h>

#include "libtransmission/error-types.h"
#include "libtransmission/error.h"
#include "libtransmission/file.h"
#include "libtransmission/log.h"
#include "libtransmission/open-files.h"
#include "libtransmission/tr-assert.h"
#include "libtransmission/tr-strbuf.h"
#include "libtransmission/types.h"
#include "libtransmission/utils.h" // _()

namespace
{

[[nodiscard]] auto is_open(tr_sys_file_t fd) noexcept
{
    return fd != TR_BAD_SYS_FILE;
}

bool preallocate_file_sparse(tr_sys_file_t fd, uint64_t length, tr_error* error)
{
    if (length == 0U)
    {
        return true;
    }

    auto local_error = tr_error{};

    if (tr_sys_file_preallocate(fd, length, TR_SYS_FILE_PREALLOC_SPARSE, &local_error))
    {
        return true;
    }

    tr_logAddDebug(fmt::format("Fast preallocation failed: {} ({})", local_error.message(), local_error.code()));

    if (!tr_error_is_enospc(local_error.code()))
    {
        static char constexpr Zero = '\0';

        local_error = {};

        /* fallback: the old-style seek-and-write */
        if (tr_sys_file_write_at(fd, &Zero, 1, length - 1, nullptr, &local_error) &&
            tr_sys_file_truncate(fd, length, &local_error))
        {
            return true;
        }

        tr_logAddDebug(fmt::format("Fast prellocation fallback failed: {} ({})", local_error.message(), local_error.code()));
    }

    if (error != nullptr)
    {
        *error = std::move(local_error);
    }

    return false;
}

bool preallocate_file_full(tr_sys_file_t fd, uint64_t length, tr_error* error)
{
    if (length == 0U)
    {
        return true;
    }

    auto local_error = tr_error{};

    if (tr_sys_file_preallocate(fd, length, 0, &local_error))
    {
        return true;
    }

    tr_logAddDebug(fmt::format("Full preallocation failed: {} ({})", local_error.message(), local_error.code()));

    if (!tr_error_is_enospc(local_error.code()))
    {
        auto buf = std::array<uint8_t, 4096>{};
        bool success = true;

        local_error = {};

        /* fallback: the old-fashioned way */
        while (success && length > 0)
        {
            uint64_t const this_pass = std::min(length, uint64_t{ std::size(buf) });
            uint64_t bytes_written = 0;
            auto const bytes = std::as_bytes(std::span{ buf }.first(static_cast<size_t>(this_pass)));
            success = tr_sys_file_write(fd, bytes.data(), bytes.size_bytes(), &bytes_written, &local_error);
            length -= bytes_written;
        }

        if (success)
        {
            return true;
        }

        tr_logAddDebug(fmt::format("Full preallocation fallback failed: {} ({})", local_error.message(), local_error.code()));
    }

    if (error != nullptr)
    {
        *error = std::move(local_error);
    }

    return false;
}

} // unnamed namespace

// ---

tr_open_files::Handle tr_open_files::acquire(tr_torrent_id_t tor_id, tr_file_index_t file_num, bool writable)
{
    auto const lock = std::scoped_lock{ mutex_ };
    if (auto* const found = pool_.get(make_key(tor_id, file_num)); found != nullptr && *found != nullptr)
    {
        if (writable && !(*found)->writable_)
        {
            return {};
        }

        return Handle{ *found };
    }

    return {};
}

tr_open_files::Handle tr_open_files::acquire(
    tr_torrent_id_t tor_id,
    tr_file_index_t file_num,
    bool writable,
    std::string_view const filename,
    tr_file_preallocation allocation,
    uint64_t file_size,
    bool* created)
{
    if (created != nullptr)
    {
        *created = false;
    }

    auto key = make_key(tor_id, file_num);
    {
        auto lock = std::unique_lock{ mutex_ };
        opening_cv_.wait(lock, [this, &key]() { return !opening_.contains(key); });

        if (auto* const found = pool_.get(key); found != nullptr && *found != nullptr)
        {
            if (!writable || (*found)->writable_)
            {
                return Handle{ *found };
            }

            pool_.erase(key); // drop cache ref so we can re-open as writable
        }

        opening_.insert(key);
    }

    struct OpeningGuard
    {
        tr_open_files& self;
        Key const& key;
        bool finished = false;

        ~OpeningGuard()
        {
            if (!finished)
            {
                auto const lock = std::scoped_lock{ self.mutex_ };
                self.opening_.erase(key);
                self.opening_cv_.notify_all();
            }
        }
    };
    auto guard = OpeningGuard{ .self = *this, .key = key };

    // Perform directory creation, stat, open, preallocate, and truncate outside mutex_.
    auto error = tr_error{};
    if (writable)
    {
        if (auto const dir = tr_sys_path_dirname(filename); !tr_sys_dir_create(dir, TR_SYS_DIR_CREATE_PARENTS, 0777, &error))
        {
            auto const saved_errno = error ? error.code() : errno;
            tr_logAddError(
                fmt::format(
                    fmt::runtime(_("Couldn't create '{path}': {error} ({error_code})")),
                    fmt::arg("path", dir),
                    fmt::arg("error", error.message()),
                    fmt::arg("error_code", error.code())));
            errno = saved_errno;
            return {};
        }
    }

    auto const info = tr_sys_path_get_info(filename);
    bool const already_existed = info && info->isFile();

    // we need write permissions to resize the file
    bool const resize_needed = already_existed && (file_size < info->size);
    writable |= resize_needed;

    // open the file
    int flags = writable ? (TR_SYS_FILE_WRITE | TR_SYS_FILE_CREATE) : 0;
    flags |= TR_SYS_FILE_READ;
    auto const fd = tr_sys_file_open(filename, flags, 0666, &error);
    if (!is_open(fd))
    {
        auto const saved_errno = error ? error.code() : errno;
        tr_logAddError(
            fmt::format(
                fmt::runtime(_("Couldn't open '{path}': {error} ({error_code})")),
                fmt::arg("path", filename),
                fmt::arg("error", error.message()),
                fmt::arg("error_code", error.code())));
        errno = saved_errno;
        return {};
    }

    if (writable && !already_existed && allocation != tr_file_preallocation::None)
    {
        bool success = false;
        char const* type = nullptr;

        if (allocation == tr_file_preallocation::Full)
        {
            success = preallocate_file_full(fd, file_size, &error);
            type = "full";
        }
        else if (allocation == tr_file_preallocation::Sparse)
        {
            success = preallocate_file_sparse(fd, file_size, &error);
            type = "sparse";
        }

        TR_ASSERT(type != nullptr);

        if (!success)
        {
            auto const saved_errno = error ? error.code() : errno;
            tr_logAddError(
                fmt::format(
                    fmt::runtime(_("Couldn't preallocate '{path}': {error} ({error_code})")),
                    fmt::arg("path", filename),
                    fmt::arg("error", error.message()),
                    fmt::arg("error_code", error.code())));
            tr_sys_file_close(fd);
            errno = saved_errno;
            return {};
        }

        tr_logAddDebug(fmt::format("Preallocated file '{}' ({}, size: {})", filename, type, file_size));
    }

    // If the file already exists and it's too large, truncate it.
    // This is a fringe case that happens if a torrent's been updated
    // and one of the updated torrent's files is smaller.
    // https://trac.transmissionbt.com/ticket/2228
    // https://bugs.launchpad.net/ubuntu/+source/transmission/+bug/318249
    if (resize_needed && !tr_sys_file_truncate(fd, file_size, &error))
    {
        auto const saved_errno = error ? error.code() : errno;
        tr_logAddWarn(
            fmt::format(
                fmt::runtime(_("Couldn't truncate '{path}': {error} ({error_code})")),
                fmt::arg("path", filename),
                fmt::arg("error", error.message()),
                fmt::arg("error_code", error.code())));
        tr_sys_file_close(fd);
        errno = saved_errno;
        return {};
    }

    auto file = std::make_shared<File>(fd, writable);
    {
        auto const lock = std::scoped_lock{ mutex_ };
        opening_.erase(key);
        guard.finished = true;
        pool_.add(std::move(key)) = file;
        opening_cv_.notify_all();
    }

    if (created != nullptr)
    {
        *created = !already_existed;
    }

    return Handle{ std::move(file) };
}

std::optional<tr_sys_file_t> tr_open_files::get(tr_torrent_id_t tor_id, tr_file_index_t file_num, bool writable)
{
    if (auto handle = acquire(tor_id, file_num, writable))
    {
        return handle.fd();
    }

    return {};
}

std::optional<tr_sys_file_t> tr_open_files::get(
    tr_torrent_id_t tor_id,
    tr_file_index_t file_num,
    bool writable,
    std::string_view const filename,
    tr_file_preallocation allocation,
    uint64_t file_size)
{
    if (auto handle = acquire(tor_id, file_num, writable, filename, allocation, file_size))
    {
        return handle.fd();
    }

    return {};
}

void tr_open_files::close_all()
{
    auto lock = std::unique_lock{ mutex_ };
    opening_cv_.wait(lock, [this]() { return opening_.empty(); });
    pool_.clear();
}

void tr_open_files::close_torrent(tr_torrent_id_t tor_id)
{
    auto lock = std::unique_lock{ mutex_ };
    opening_cv_.wait(
        lock,
        [this, tor_id]()
        {
            return std::ranges::none_of(opening_, [tor_id](Key const& key) { return key.first == tor_id; });
        });
    pool_.erase_if([&tor_id](Key const& key, std::shared_ptr<File> const& /*unused*/) { return key.first == tor_id; });
}

void tr_open_files::close_file(tr_torrent_id_t tor_id, tr_file_index_t file_num)
{
    auto const key = make_key(tor_id, file_num);
    auto lock = std::unique_lock{ mutex_ };
    opening_cv_.wait(lock, [this, &key]() { return !opening_.contains(key); });
    pool_.erase(key);
}

tr_open_files::File::~File()
{
    if (is_open(fd_))
    {
        tr_sys_file_close(fd_);
    }
}
