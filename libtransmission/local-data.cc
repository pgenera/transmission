// This file Copyright © Mnemosyne LLC.
// It may be used under GPLv2 (SPDX: GPL-2.0-only), GPLv3 (SPDX: GPL-3.0-only),
// or any future license endorsed by Mnemosyne LLC.
// License text can be found in the licenses/ folder.

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <fmt/format.h>

#include "libtransmission/local-data.h"

#include "libtransmission/block-info.h"
#include "libtransmission/crypto-utils.h"
#include "libtransmission/env.h"
#include "libtransmission/error.h"
#include "libtransmission/file-piece-map.h"
#include "libtransmission/file.h"
#include "libtransmission/log.h"
#include "libtransmission/open-files.h"
#include "libtransmission/session.h"
#include "libtransmission/string-utils.h"
#include "libtransmission/torrent-files.h"
#include "libtransmission/torrent.h"
#include "libtransmission/torrents.h"
#include "libtransmission/tr-assert.h"
#include "libtransmission/tr-macros.h"
#include "libtransmission/tr-strbuf.h"
#include "libtransmission/transmission.h"
#include "libtransmission/utils.h"

using namespace std::literals;

namespace tr
{
namespace
{

std::atomic<uint64_t> global_enqueued_write_bytes_{ 0U };

[[nodiscard]] tr_error make_error(tr_error_code_t err)
{
    auto error = tr_error{};
    if (err != 0)
    {
        error.set_from_errno(err);
    }

    return error;
}

[[nodiscard]] constexpr bool spans_overlap(tr_byte_span_t const& a, tr_byte_span_t const& b) noexcept
{
    return a.begin < b.end && b.begin < a.end;
}

bool read_entire_buf(tr_sys_file_t const fd, uint64_t file_offset, std::span<uint8_t> buf, tr_error& error)
{
    while (!std::empty(buf))
    {
        auto n_read = uint64_t{};
        if (!tr_sys_file_read_at(fd, std::data(buf), std::size(buf), file_offset, &n_read, &error))
        {
            if (error.code() == EINTR)
            {
                error = {};
                continue;
            }
            if (!error)
            {
                error.set_from_errno(EIO);
            }
            return false;
        }
        if (n_read == 0U)
        {
            error.set_from_errno(EIO);
            return false;
        }

        buf = buf.subspan(n_read);
        file_offset += n_read;
    }

    return true;
}

bool write_entire_buf(tr_sys_file_t const fd, uint64_t file_offset, std::span<uint8_t const> buf, tr_error& error)
{
    while (!std::empty(buf))
    {
        auto n_written = uint64_t{};
        if (!tr_sys_file_write_at(fd, std::data(buf), std::size(buf), file_offset, &n_written, &error))
        {
            if (error.code() == EINTR)
            {
                error = {};
                continue;
            }
            if (!error)
            {
                error.set_from_errno(EIO);
            }
            return false;
        }
        if (n_written == 0U)
        {
            error.set_from_errno(EIO);
            return false;
        }

        buf = buf.subspan(n_written);
        file_offset += n_written;
    }

    return true;
}

struct TorrentIoSnapshot
{
    tr_torrent_id_t id = 0;
    uint64_t version = 0;
    tr_session* session = nullptr;
    tr_block_info block_info;
    tr_file_piece_map fpm;
    tr_torrent_files files;
    std::vector<bool> files_wanted;
    std::string download_dir;
    std::string incomplete_dir;
    std::string current_dir;
    std::string name;
    tr_file_preallocation preallocation_mode = tr_file_preallocation::Sparse;
    bool incomplete_file_naming_enabled = false;

    explicit TorrentIoSnapshot(tr_torrent const& tor)
        : id{ tor.id() }
        , version{ tor.io_state_version() }
        , session{ tor.session }
        , block_info{ tor.block_info() }
        , fpm{ tor.block_info(), nullptr, 0U }
        , files{ tor.files() }
        , download_dir{ tor.download_dir().sv() }
        , incomplete_dir{ tor.incomplete_dir().sv() }
        , current_dir{ tor.current_dir().sv() }
        , name{ tor.name() }
        , preallocation_mode{ tor.session != nullptr ? tor.session->preallocationMode() : tr_file_preallocation::None }
        , incomplete_file_naming_enabled{ tor.session != nullptr && tor.session->isIncompleteFileNamingEnabled() }
    {
        auto const n_files = files.file_count();
        auto file_sizes = std::vector<uint64_t>{};
        file_sizes.reserve(n_files);
        files_wanted.reserve(n_files);
        for (tr_file_index_t i = 0; i < n_files; ++i)
        {
            file_sizes.push_back(files.file_size(i));
            files_wanted.push_back(tor.file_is_wanted(i));
        }

        fpm = tr_file_piece_map{ block_info, std::data(file_sizes), std::size(file_sizes) };
    }

    [[nodiscard]] bool is_in_torrent(uint64_t const byte_offset, uint64_t const len) const noexcept
    {
        auto const total_size = block_info.total_size();
        return byte_offset < total_size && len <= total_size - byte_offset;
    }

    [[nodiscard]] bool file_is_wanted(tr_file_index_t const file_index) const noexcept
    {
        return file_index < std::size(files_wanted) && files_wanted[file_index];
    }

    [[nodiscard]] std::optional<tr_torrent_files::FoundFile> find_file(tr_file_index_t const file_index) const
    {
        auto paths = std::array<std::string_view, 2>{};
        auto n_paths = size_t{};

        if (!std::empty(download_dir))
        {
            paths[n_paths++] = download_dir;
        }
        if (!std::empty(incomplete_dir))
        {
            paths[n_paths++] = incomplete_dir;
        }

        return files.find(file_index, std::data(paths), n_paths);
    }
};

class DefaultBackend final : public LocalData::Backend
{
public:
    DefaultBackend(tr_torrents const& torrents, tr_open_files& open_files)
        : open_files_{ open_files }
        , torrents_{ torrents }
    {
    }

    void set_post_callback(LocalData::PostCallback post_callback) override
    {
        post_callback_ = std::move(post_callback);
    }

    void prepare_torrent(tr_torrent_id_t const id) override
    {
        auto const* const tor = torrents_.get(id);
        if (tor == nullptr || tor->session == nullptr)
        {
            forget_torrent(id);
            return;
        }

        auto const version = tor->io_state_version();
        auto const prealloc = tor->session->preallocationMode();
        auto const incomplete_naming = tor->session->isIncompleteFileNamingEnabled();

        {
            auto const lock = std::scoped_lock{ snapshots_mutex_ };
            if (auto const iter = snapshots_.find(id); iter != std::end(snapshots_))
            {
                auto const& existing = iter->second;
                if (existing->version == version && existing->preallocation_mode == prealloc &&
                    existing->incomplete_file_naming_enabled == incomplete_naming)
                {
                    return;
                }
            }
        }

        auto snapshot = std::make_shared<TorrentIoSnapshot const>(*tor);
        auto const lock = std::scoped_lock{ snapshots_mutex_ };
        snapshots_.insert_or_assign(id, std::move(snapshot));
    }

    void forget_torrent(tr_torrent_id_t const id) override
    {
        auto const lock = std::scoped_lock{ snapshots_mutex_ };
        snapshots_.erase(id);
    }

    [[nodiscard]] tr_byte_span_t piece_byte_span(tr_torrent_id_t const id, tr_piece_index_t const piece) const override
    {
        if (auto const snapshot = get_snapshot(id); snapshot != nullptr && piece < snapshot->block_info.piece_count())
        {
            return snapshot->block_info.byte_span_for_piece(piece);
        }

        return { .begin = 0U, .end = std::numeric_limits<uint64_t>::max() };
    }

    [[nodiscard]] tr_error_code_t read(tr_torrent_id_t const id, tr_byte_span_t const byte_span, LocalData::BlockData& setme)
        override
    {
        if (!byte_span.is_valid())
        {
            return TR_ERROR_EINVAL;
        }

        auto const len = byte_span.size();
        if (len > tr_block_info::BlockSize)
        {
            return TR_ERROR_EINVAL;
        }
        auto const span_size = static_cast<size_t>(len);

        auto const snapshot = get_snapshot(id);
        if (snapshot == nullptr || !snapshot->is_in_torrent(byte_span.begin, span_size))
        {
            return TR_ERROR_EINVAL;
        }

        setme.resize(span_size);
        auto error = tr_error{};
        auto [file_index, file_offset] = snapshot->fpm.file_offset(byte_span.begin);
        auto buf = std::span{ std::data(setme), span_size };
        while (!std::empty(buf) && !error && file_index < snapshot->files.file_count())
        {
            auto const bytes_this_pass = std::min<uint64_t>(
                std::size(buf),
                snapshot->files.file_size(file_index) - file_offset);
            read_bytes(*snapshot, file_index, file_offset, buf.first(bytes_this_pass), error);
            buf = buf.subspan(bytes_this_pass);
            ++file_index;
            file_offset = 0U;
        }

        return error.code();
    }

    [[nodiscard]] tr_error_code_t test_piece(
        tr_torrent_id_t const id,
        tr_piece_index_t const piece,
        tr_sha1_digest_t& setme_hash) override
    {
        auto const snapshot = get_snapshot(id);
        if (snapshot == nullptr || piece >= snapshot->block_info.piece_count())
        {
            return TR_ERROR_EINVAL;
        }

        // Read and hash pieces in 256 KiB chunks to minimize pread and fd-pool overhead.
        static constexpr size_t ChunkSize = 256U * 1024U;
        thread_local auto buffer = std::array<uint8_t, ChunkSize>{};

        auto sha = tr_sha1{};
        auto const [begin_byte, end_byte] = snapshot->block_info.byte_span_for_piece(piece);
        auto bytes_left = end_byte - begin_byte;
        auto [file_index, file_offset] = snapshot->fpm.file_offset(begin_byte);
        auto error = tr_error{};

        while (bytes_left > 0U && !error && file_index < snapshot->files.file_count())
        {
            auto const file_size = snapshot->files.file_size(file_index);
            if (file_size == 0U || file_offset >= file_size)
            {
                ++file_index;
                file_offset = 0U;
                continue;
            }

            auto const chunk_size = static_cast<size_t>(std::min({ bytes_left, file_size - file_offset, uint64_t{ ChunkSize } }));
            read_bytes(*snapshot, file_index, file_offset, std::span{ std::data(buffer), chunk_size }, error);
            if (error)
            {
                return error.code();
            }

            sha.add(std::data(buffer), chunk_size);
            bytes_left -= chunk_size;
            file_offset += chunk_size;
            if (file_offset >= file_size)
            {
                ++file_index;
                file_offset = 0U;
            }
        }

        if (error)
        {
            return error.code();
        }

        setme_hash = sha.finish();
        return 0;
    }

    [[nodiscard]] tr_error_code_t write(
        tr_torrent_id_t const id,
        tr_byte_span_t const byte_span,
        LocalData::BlockData const& data) override
    {
        if (!byte_span.is_valid())
        {
            return TR_ERROR_EINVAL;
        }

        auto const len = byte_span.size();
        if (len > std::size(data))
        {
            return TR_ERROR_EINVAL;
        }
        auto const span_size = static_cast<size_t>(len);

        auto const snapshot = get_snapshot(id);
        if (snapshot == nullptr || !snapshot->is_in_torrent(byte_span.begin, span_size))
        {
            return TR_ERROR_EINVAL;
        }

        auto error = tr_error{};
        auto [file_index, file_offset] = snapshot->fpm.file_offset(byte_span.begin);
        auto buf = std::span{ std::data(data), span_size };
        while (!std::empty(buf) && !error && file_index < snapshot->files.file_count())
        {
            auto const bytes_this_pass = std::min<uint64_t>(
                std::size(buf),
                snapshot->files.file_size(file_index) - file_offset);
            write_bytes(*snapshot, file_index, file_offset, buf.first(bytes_this_pass), error);
            buf = buf.subspan(bytes_this_pass);
            ++file_index;
            file_offset = 0U;
        }

        return error.code();
    }

    [[nodiscard]] tr_error_code_t move(
        tr_torrent_id_t const id,
        std::string_view const old_parent,
        std::string_view const parent,
        std::string_view const parent_name) override
    {
        return move(id, old_parent, parent, parent_name, nullptr);
    }

    [[nodiscard]] tr_error_code_t move(
        tr_torrent_id_t const id,
        std::string_view const old_parent,
        std::string_view const parent,
        std::string_view const parent_name,
        std::atomic<bool> const* const cancel) override
    {
        auto const snapshot = get_snapshot(id);
        if (snapshot == nullptr)
        {
            return TR_ERROR_EINVAL;
        }

        open_files_.close_torrent(id);

        auto error = tr_error{};
        if (snapshot->files.move(old_parent, parent, parent_name, &error, cancel))
        {
            return 0;
        }

        return error ? error.code() : EIO;
    }

    [[nodiscard]] tr_error_code_t remove(tr_torrent_id_t const id, tr_torrent_remove_func remove_func) override
    {
        auto* const tor = torrents_.get(id);
        if (tor == nullptr)
        {
            return TR_ERROR_EINVAL;
        }

        if (!remove_func)
        {
            remove_func = tr_sys_path_remove;
        }

        auto error = tr_error{};
        tor->files().remove(tor->current_dir(), tor->name(), remove_func, &error);
        return error ? error.code() : 0;
    }

    void rename(
        tr_torrent_id_t const id,
        std::string_view const oldpath,
        std::string_view const newname,
        tr_torrent_rename_done_func callback) override
    {
        auto* const tor = torrents_.get(id);
        if (tor == nullptr)
        {
            if (callback != nullptr)
            {
                callback(id, oldpath, newname, make_error(TR_ERROR_EINVAL));
            }
            return;
        }

        tr_torrentRenamePath(tor, oldpath, newname, std::move(callback));
    }

    void close_all() override
    {
        open_files_.close_all();
    }

    void close_torrent(tr_torrent_id_t const tor_id) override
    {
        open_files_.close_torrent(tor_id);
    }

    void close_file(tr_torrent_id_t const tor_id, tr_file_index_t const file_num) override
    {
        open_files_.close_file(tor_id, file_num);
    }

private:
    [[nodiscard]] std::shared_ptr<TorrentIoSnapshot const> get_snapshot(tr_torrent_id_t const id) const
    {
        auto const lock = std::scoped_lock{ snapshots_mutex_ };
        if (auto const iter = snapshots_.find(id); iter != std::end(snapshots_))
        {
            return iter->second;
        }

        return {};
    }

    [[nodiscard]] tr_open_files::Handle get_fd(
        TorrentIoSnapshot const& snapshot,
        bool const writable,
        tr_file_index_t const file_index,
        tr_error& error)
    {
        if (auto fd = open_files_.acquire(snapshot.id, file_index, writable); fd)
        {
            return fd;
        }

        auto const file_size = snapshot.files.file_size(file_index);
        auto const prealloc = writable && snapshot.file_is_wanted(file_index) ? snapshot.preallocation_mode :
                                                                                tr_file_preallocation::None;
        if (auto const found = snapshot.find_file(file_index); found)
        {
            auto fd = open_files_.acquire(snapshot.id, file_index, writable, found->filename(), prealloc, file_size);
            if (!fd)
            {
                auto const err = errno != 0 ? errno : EIO;
                error.set(
                    err,
                    fmt::format(
                        fmt::runtime(_("Couldn't get '{path}': {error} ({error_code})")),
                        fmt::arg("path", snapshot.files.path(file_index)),
                        fmt::arg("error", tr_strerror(err)),
                        fmt::arg("error_code", err)));
            }
            return fd;
        }

        auto err = ENOENT;
        if (writable)
        {
            auto const suffix = snapshot.incomplete_file_naming_enabled ? tr_torrent_files::PartialFileSuffix : ""sv;
            auto const filename = tr_pathbuf{ snapshot.current_dir, '/', snapshot.files.path(file_index), suffix };
            auto created = false;
            if (auto fd = open_files_.acquire(snapshot.id, file_index, writable, filename, prealloc, file_size, &created); fd)
            {
                if (created)
                {
                    notify_file_created(snapshot.session);
                }
                return fd;
            }

            err = errno != 0 ? errno : EIO;
        }

        error.set(
            err,
            fmt::format(
                fmt::runtime(_("Couldn't get '{path}': {error} ({error_code})")),
                fmt::arg("path", snapshot.files.path(file_index)),
                fmt::arg("error", tr_strerror(err)),
                fmt::arg("error_code", err)));
        return {};
    }

    void notify_file_created(tr_session* const session) const
    {
        if (session == nullptr)
        {
            return;
        }

        if (post_callback_)
        {
            post_callback_([session]() { session->add_file_created(); });
        }
        else
        {
            session->add_file_created();
        }
    }

    void read_bytes(
        TorrentIoSnapshot const& snapshot,
        tr_file_index_t const file_index,
        uint64_t const file_offset,
        std::span<uint8_t> buf,
        tr_error& error)
    {
        auto const file_size = snapshot.files.file_size(file_index);
        if (file_size == 0U)
        {
            return;
        }

        auto const fd = get_fd(snapshot, false, file_index, error);
        if (!fd || error)
        {
            return;
        }

        read_entire_buf(*fd, file_offset, buf, error);
        if (error)
        {
            tr_logAddError(
                fmt::format(
                    fmt::runtime(_("Couldn't read '{path}': {error} ({error_code})")),
                    fmt::arg("path", snapshot.files.path(file_index)),
                    fmt::arg("error", error.message()),
                    fmt::arg("error_code", error.code())),
                snapshot.name);
        }
    }

    void write_bytes(
        TorrentIoSnapshot const& snapshot,
        tr_file_index_t const file_index,
        uint64_t const file_offset,
        std::span<uint8_t const> buf,
        tr_error& error)
    {
        auto const file_size = snapshot.files.file_size(file_index);
        if (file_size == 0U)
        {
            return;
        }

        auto const fd = get_fd(snapshot, true, file_index, error);
        if (!fd || error)
        {
            return;
        }

        write_entire_buf(*fd, file_offset, buf, error);
        if (error)
        {
            tr_logAddError(
                fmt::format(
                    fmt::runtime(_("Couldn't save '{path}': {error} ({error_code})")),
                    fmt::arg("path", snapshot.files.path(file_index)),
                    fmt::arg("error", error.message()),
                    fmt::arg("error_code", error.code())),
                snapshot.name);
        }
    }

    tr_open_files& open_files_;
    tr_torrents const& torrents_;
    LocalData::PostCallback post_callback_;

    mutable std::mutex snapshots_mutex_;
    std::unordered_map<tr_torrent_id_t, std::shared_ptr<TorrentIoSnapshot const>> snapshots_;
};

} // namespace

class LocalData::Impl
{
public:
    Impl(std::unique_ptr<Backend> backend, size_t worker_count, PostCallback post_callback)
        : backend_{ std::move(backend) }
        , post_callback_{ std::move(post_callback) }
        , worker_count_{ worker_count }
    {
        backend_->set_post_callback(post_callback_);

        if (worker_count_ > 0U)
        {
            workers_.reserve(worker_count_);
            for (size_t i = 0; i < worker_count_; ++i)
            {
                workers_.emplace_back([this]() { worker_loop(); });
            }
            move_worker_ = std::thread{ [this]() { move_worker_loop(); } };
        }
    }

    ~Impl()
    {
        shutdown();
    }

    Impl(Impl const&) = delete;
    Impl(Impl&&) = delete;
    Impl& operator=(Impl const&) = delete;
    Impl& operator=(Impl&&) = delete;

    void read(tr_torrent_id_t const id, tr_byte_span_t const byte_span, OnRead on_read)
    {
        backend_->prepare_torrent(id);

        if (worker_count_ == 0U)
        {
            auto data = std::make_unique<BlockData>();
            auto const err = backend_->read(id, byte_span, *data);
            if (err != 0)
            {
                data.reset();
            }

            if (on_read)
            {
                auto shared_data = std::make_shared<std::unique_ptr<BlockData>>(std::move(data));
                dispatch(
                    [cb = std::move(on_read), id, byte_span, err, shared_data = std::move(shared_data)]() mutable
                    { std::move(cb)(id, byte_span, make_error(err), std::move(*shared_data)); });
            }
            return;
        }

        auto task = Task{};
        task.kind = TaskKind::Read;
        task.tor_id = id;
        task.span = byte_span;
        task.on_read = std::move(on_read);
        enqueue(std::move(task));
    }

    void test_piece(tr_torrent_id_t const id, tr_piece_index_t const piece, OnTest on_test)
    {
        backend_->prepare_torrent(id);

        if (worker_count_ == 0U)
        {
            auto hash = tr_sha1_digest_t{};
            auto const err = backend_->test_piece(id, piece, hash);
            if (on_test)
            {
                dispatch(
                    [cb = std::move(on_test), id, piece, err, hash]() mutable
                    {
                        std::move(cb)(
                            id,
                            piece,
                            make_error(err),
                            err == 0 ? std::optional<tr_sha1_digest_t>{ hash } : std::nullopt);
                    });
            }
            return;
        }

        auto task = Task{};
        task.kind = TaskKind::TestPiece;
        task.tor_id = id;
        task.piece = piece;
        task.span = backend_->piece_byte_span(id, piece);
        task.on_test = std::move(on_test);
        enqueue(std::move(task));
    }

    void write(
        tr_torrent_id_t const id,
        tr_byte_span_t const byte_span,
        std::unique_ptr<BlockData> data,
        OnWrite on_write)
    {
        backend_->prepare_torrent(id);

        if (data == nullptr)
        {
            if (on_write)
            {
                dispatch(
                    [cb = std::move(on_write), id, byte_span]() mutable
                    { std::move(cb)(id, byte_span, make_error(TR_ERROR_EINVAL)); });
            }
            return;
        }

        if (worker_count_ == 0U)
        {
            auto const err = backend_->write(id, byte_span, *data);
            if (on_write)
            {
                dispatch([cb = std::move(on_write), id, byte_span, err]() mutable { std::move(cb)(id, byte_span, make_error(err)); });
            }
            return;
        }

        auto task = Task{};
        task.kind = TaskKind::Write;
        task.tor_id = id;
        task.span = byte_span;
        task.write_bytes = byte_span.is_valid() ? byte_span.size() : 0U;
        task.data = std::move(data);
        task.on_write = std::move(on_write);
        enqueue(std::move(task));
    }

    void move(
        tr_torrent_id_t const id,
        std::string_view const old_parent,
        std::string_view const parent,
        std::string_view const parent_name,
        OnMove on_move)
    {
        backend_->prepare_torrent(id);

        if (worker_count_ == 0U)
        {
            auto hook = MoveHook{};
            {
                auto const lock = std::scoped_lock{ mutex_ };
                hook = before_move_hook_;
            }
            if (hook)
            {
                hook(id, nullptr);
            }
            auto const err = backend_->move(id, old_parent, parent, parent_name, nullptr);
            if (on_move)
            {
                dispatch([cb = std::move(on_move), id, err]() mutable { std::move(cb)(id, make_error(err)); });
            }
            return;
        }

        auto task = Task{};
        task.kind = TaskKind::Move;
        task.tor_id = id;
        task.span = { .begin = 0U, .end = std::numeric_limits<uint64_t>::max() };
        task.old_parent = std::string{ old_parent };
        task.parent = std::string{ parent };
        task.parent_name = std::string{ parent_name };
        task.on_move = std::move(on_move);
        task.cancel_flag = std::make_shared<std::atomic<bool>>(false);

        {
            auto const lock = std::scoped_lock{ mutex_ };
            TR_ASSERT(!stopping_);
            task.seq = next_seq_++;
            move_queue_.emplace_back(std::move(task));
            ++torrent_move_pending_[id];
            ++total_move_pending_;
        }

        move_cv_.notify_one();
    }

    void cancel_moves(tr_torrent_id_t const tor_id)
    {
        if (worker_count_ == 0U)
        {
            return;
        }

        auto cancelled = std::vector<Task>{};
        auto notify_drain = false;
        auto waiting = size_t{ 0U };
        auto wake_count = size_t{ 0U };
        {
            auto const lock = std::scoped_lock{ mutex_ };
            for (auto iter = std::begin(move_queue_); iter != std::end(move_queue_);)
            {
                if (iter->tor_id == tor_id)
                {
                    cancelled.emplace_back(std::move(*iter));
                    iter = move_queue_.erase(iter);
                    if (auto const pending_iter = torrent_move_pending_.find(tor_id);
                        pending_iter != std::end(torrent_move_pending_))
                    {
                        if (--pending_iter->second == 0U)
                        {
                            torrent_move_pending_.erase(pending_iter);
                            notify_drain = true;
                        }
                    }
                    if (--total_move_pending_ == 0U)
                    {
                        notify_drain = true;
                    }
                }
                else
                {
                    ++iter;
                }
            }

            if (active_move_.has_value() && active_move_->tor_id == tor_id)
            {
                active_move_->cancel_flag->store(true, std::memory_order_relaxed);
            }

            if (!std::empty(cancelled))
            {
                waiting = waiting_workers_;
                wake_count = count_runnable_wakeups_locked(waiting);
            }
        }

        if (wake_count > 0U)
        {
            notify_workers(wake_count, waiting);
        }

        for (auto& task : cancelled)
        {
            if (task.on_move)
            {
                dispatch(
                    [cb = std::move(task.on_move), tor_id]() mutable { std::move(cb)(tor_id, make_error(ECANCELED)); });
            }
        }

        if (notify_drain)
        {
            drain_cv_.notify_all();
        }

        auto lock = std::unique_lock{ mutex_ };
        drain_cv_.wait(lock, [this, tor_id]() { return !torrent_move_pending_.contains(tor_id); });
    }

    void set_before_move_hook(MoveHook hook)
    {
        auto const lock = std::scoped_lock{ mutex_ };
        before_move_hook_ = std::move(hook);
    }

    void close_torrent(tr_torrent_id_t const tor_id)
    {
        drain_torrent_io(tor_id);
        backend_->close_torrent(tor_id);

        auto should_forget = false;
        {
            auto const lock = std::scoped_lock{ mutex_ };
            should_forget = !torrent_move_pending_.contains(tor_id);
        }
        if (should_forget)
        {
            backend_->forget_torrent(tor_id);
        }
    }

    void close_file(tr_torrent_id_t const tor_id, tr_file_index_t const file_num)
    {
        drain_torrent_io(tor_id);
        backend_->close_file(tor_id, file_num);
    }

    void close_all()
    {
        drain_all();
        backend_->close_all();
    }

    void remove(tr_torrent_id_t const id, tr_torrent_remove_func remove_func)
    {
        drain_torrent_all(id);
        static_cast<void>(backend_->remove(id, std::move(remove_func)));
    }

    void rename(
        tr_torrent_id_t const id,
        std::string_view const oldpath,
        std::string_view const newname,
        tr_torrent_rename_done_func callback)
    {
        drain_torrent_all(id);
        backend_->rename(id, oldpath, newname, std::move(callback));
    }

    void shutdown()
    {
        drain_all();

        {
            auto const lock = std::scoped_lock{ mutex_ };
            if (stopping_)
            {
                return;
            }
            stopping_ = true;
            worker_cv_.notify_all();
            move_cv_.notify_all();
        }

        for (auto& worker : workers_)
        {
            if (worker.joinable())
            {
                worker.join();
            }
        }
        workers_.clear();

        if (move_worker_.joinable())
        {
            move_worker_.join();
        }
    }

    [[nodiscard]] size_t worker_count() const noexcept
    {
        return worker_count_;
    }

    [[nodiscard]] uint64_t pending_write_bytes() const noexcept
    {
        return local_enqueued_write_bytes_.load(std::memory_order_relaxed);
    }

    [[nodiscard]] uint64_t empty_worker_wakeups() const noexcept
    {
        return empty_worker_wakeups_.load(std::memory_order_relaxed);
    }

private:
    enum class TaskKind : uint8_t
    {
        Read,
        TestPiece,
        Write,
        Move,
    };

    struct Task
    {
        TaskKind kind = TaskKind::Read;
        tr_torrent_id_t tor_id = 0;
        tr_piece_index_t piece = 0;
        tr_byte_span_t span{};
        uint64_t write_bytes = 0U;
        uint64_t seq = 0U;
        std::unique_ptr<BlockData> data;
        std::string old_parent;
        std::string parent;
        std::string parent_name;
        OnRead on_read;
        OnTest on_test;
        OnWrite on_write;
        OnMove on_move;
        std::shared_ptr<std::atomic<bool>> cancel_flag;
    };

    struct ActiveTask
    {
        uint64_t seq = 0U;
        tr_torrent_id_t tor_id = 0;
        TaskKind kind = TaskKind::Read;
        tr_byte_span_t span{};
    };

    struct ActiveMove
    {
        uint64_t seq = 0U;
        tr_torrent_id_t tor_id = 0;
        std::shared_ptr<std::atomic<bool>> cancel_flag;
    };

    [[nodiscard]] static bool tasks_conflict(
        TaskKind const earlier_kind,
        tr_byte_span_t const& earlier_span,
        TaskKind const later_kind,
        tr_byte_span_t const& later_span) noexcept
    {
        if (earlier_kind == TaskKind::Move || later_kind == TaskKind::Move)
        {
            return true;
        }

        if (!spans_overlap(earlier_span, later_span))
        {
            return false;
        }

        return earlier_kind == TaskKind::Write || later_kind == TaskKind::Write;
    }

    [[nodiscard]] bool torrent_has_blocking_move_locked(tr_torrent_id_t const tor_id, uint64_t const seq) const noexcept
    {
        if (active_move_.has_value() && active_move_->tor_id == tor_id)
        {
            return true;
        }

        for (auto const& mv : move_queue_)
        {
            if (mv.tor_id == tor_id && mv.seq < seq)
            {
                return true;
            }
        }

        return false;
    }

    [[nodiscard]] bool can_run_locked(size_t const candidate_idx) const noexcept
    {
        auto const& candidate = queue_[candidate_idx];

        if (torrent_has_blocking_move_locked(candidate.tor_id, candidate.seq))
        {
            return false;
        }

        for (auto const& act : active_)
        {
            if (act.tor_id == candidate.tor_id && tasks_conflict(act.kind, act.span, candidate.kind, candidate.span))
            {
                return false;
            }
        }

        for (size_t i = 0; i < candidate_idx; ++i)
        {
            auto const& earlier = queue_[i];
            if (earlier.tor_id == candidate.tor_id &&
                tasks_conflict(earlier.kind, earlier.span, candidate.kind, candidate.span))
            {
                return false;
            }
        }

        return true;
    }

    [[nodiscard]] bool can_run_move_locked(size_t const candidate_idx) const noexcept
    {
        auto const& mv = move_queue_[candidate_idx];

        for (size_t i = 0; i < candidate_idx; ++i)
        {
            if (move_queue_[i].tor_id == mv.tor_id)
            {
                return false;
            }
        }

        for (auto const& act : active_)
        {
            if (act.tor_id == mv.tor_id && act.seq < mv.seq)
            {
                return false;
            }
        }

        for (auto const& queued : queue_)
        {
            if (queued.tor_id == mv.tor_id && queued.seq < mv.seq)
            {
                return false;
            }
        }

        return true;
    }

    [[nodiscard]] size_t count_runnable_wakeups_locked(size_t const waiting) const noexcept
    {
        if (waiting == 0U || std::empty(queue_))
        {
            return 0U;
        }

        auto scanned = size_t{ 0U };
        auto wake_count = size_t{ 0U };
        for (size_t i = 0; i < std::size(queue_) && scanned < MaxScanDepth && wake_count < waiting; ++i)
        {
            if (torrent_has_blocking_move_locked(queue_[i].tor_id, queue_[i].seq))
            {
                continue;
            }

            ++scanned;
            if (can_run_locked(i))
            {
                ++wake_count;
            }
        }

        return wake_count;
    }

    void notify_workers(size_t const wake_count, size_t const waiting)
    {
        if (wake_count >= waiting && waiting > 1U)
        {
            worker_cv_.notify_all();
        }
        else
        {
            for (size_t i = 0; i < wake_count; ++i)
            {
                worker_cv_.notify_one();
            }
        }
    }

    void dispatch(std::function<void()> fn) const
    {
        if (post_callback_)
        {
            post_callback_(std::move(fn));
        }
        else
        {
            fn();
        }
    }

    void add_write_bytes(uint64_t const n) noexcept
    {
        if (n > 0U)
        {
            local_enqueued_write_bytes_.fetch_add(n, std::memory_order_relaxed);
            global_enqueued_write_bytes_.fetch_add(n, std::memory_order_relaxed);
        }
    }

    void sub_write_bytes(uint64_t const n) noexcept
    {
        if (n > 0U)
        {
            local_enqueued_write_bytes_.fetch_sub(n, std::memory_order_relaxed);
            global_enqueued_write_bytes_.fetch_sub(n, std::memory_order_relaxed);
        }
    }

    void enqueue(Task task)
    {
        auto const write_bytes = task.write_bytes;
        auto const tor_id = task.tor_id;
        auto should_notify = false;

        {
            auto const lock = std::scoped_lock{ mutex_ };
            TR_ASSERT(!stopping_);
            task.seq = next_seq_++;
            auto const blocked_by_move = torrent_has_blocking_move_locked(tor_id, task.seq);
            queue_.emplace_back(std::move(task));
            ++torrent_io_pending_[tor_id];
            ++total_io_pending_;
            add_write_bytes(write_bytes);
            auto const awake_idle = post_callback_ ? (worker_count_ - waiting_workers_ - std::size(active_)) : size_t{ 0U };
            should_notify = !blocked_by_move && waiting_workers_ > 0U && std::size(queue_) > awake_idle;
        }

        if (should_notify)
        {
            worker_cv_.notify_one();
        }
    }

    std::optional<Task> pop_next_runnable_locked()
    {
        auto scanned = size_t{ 0U };
        for (size_t i = 0; i < std::size(queue_) && scanned < MaxScanDepth; ++i)
        {
            if (torrent_has_blocking_move_locked(queue_[i].tor_id, queue_[i].seq))
            {
                continue;
            }

            ++scanned;
            if (can_run_locked(i))
            {
                auto task = std::move(queue_[i]);
                queue_.erase(std::begin(queue_) + static_cast<std::ptrdiff_t>(i));
                active_.push_back({ .seq = task.seq, .tor_id = task.tor_id, .kind = task.kind, .span = task.span });
                return task;
            }
        }

        return std::nullopt;
    }

    std::optional<Task> pop_next_runnable_move_locked()
    {
        for (size_t i = 0; i < std::size(move_queue_); ++i)
        {
            if (can_run_move_locked(i))
            {
                auto task = std::move(move_queue_[i]);
                move_queue_.erase(std::begin(move_queue_) + static_cast<std::ptrdiff_t>(i));
                active_move_ = ActiveMove{ .seq = task.seq, .tor_id = task.tor_id, .cancel_flag = task.cancel_flag };
                return task;
            }
        }

        return std::nullopt;
    }

    void execute_task(Task task)
    {
        auto const tor_id = task.tor_id;
        auto const seq = task.seq;
        std::function<void()> completion;

        switch (task.kind)
        {
        case TaskKind::Read:
            {
                auto data = std::make_unique<BlockData>();
                auto const err = backend_->read(tor_id, task.span, *data);
                if (err != 0)
                {
                    data.reset();
                }

                if (task.on_read)
                {
                    auto shared_data = std::make_shared<std::unique_ptr<BlockData>>(std::move(data));
                    completion =
                        [cb = std::move(task.on_read), tor_id, span = task.span, err, shared_data = std::move(shared_data)]() mutable
                    { std::move(cb)(tor_id, span, make_error(err), std::move(*shared_data)); };
                }
                break;
            }

        case TaskKind::TestPiece:
            {
                auto hash = tr_sha1_digest_t{};
                auto const err = backend_->test_piece(tor_id, task.piece, hash);
                if (task.on_test)
                {
                    completion = [cb = std::move(task.on_test), tor_id, piece = task.piece, err, hash]() mutable
                    {
                        std::move(cb)(
                            tor_id,
                            piece,
                            make_error(err),
                            err == 0 ? std::optional<tr_sha1_digest_t>{ hash } : std::nullopt);
                    };
                }
                break;
            }

        case TaskKind::Write:
            {
                auto const err = backend_->write(tor_id, task.span, *task.data);
                sub_write_bytes(task.write_bytes);
                task.data.reset();
                if (task.on_write)
                {
                    completion = [cb = std::move(task.on_write), tor_id, span = task.span, err]() mutable
                    { std::move(cb)(tor_id, span, make_error(err)); };
                }
                break;
            }

        case TaskKind::Move:
            TR_ASSERT(false);
            break;
        }

        // Remove from active_ before dispatching so non-conflicting queued tasks and waiting moves can proceed immediately.
        auto waiting = size_t{ 0U };
        auto wake_count = size_t{ 0U };
        auto wake_move = false;
        {
            auto const lock = std::scoped_lock{ mutex_ };
            std::erase_if(active_, [seq](ActiveTask const& act) { return act.seq == seq; });
            waiting = waiting_workers_;
            wake_count = count_runnable_wakeups_locked(waiting);
            wake_move = !std::empty(move_queue_);
        }

        notify_workers(wake_count, waiting);
        if (wake_move)
        {
            move_cv_.notify_one();
        }

        if (completion)
        {
            dispatch(std::move(completion));
        }

        bool notify_drain = false;
        {
            auto const lock = std::scoped_lock{ mutex_ };
            if (auto const iter = torrent_io_pending_.find(tor_id); iter != std::end(torrent_io_pending_))
            {
                if (--iter->second == 0U)
                {
                    torrent_io_pending_.erase(iter);
                    notify_drain = true;
                }
            }
            if (--total_io_pending_ == 0U)
            {
                notify_drain = true;
            }
        }

        if (notify_drain)
        {
            drain_cv_.notify_all();
        }
    }

    void execute_move(Task task)
    {
        auto const tor_id = task.tor_id;
        auto hook = MoveHook{};
        {
            auto const lock = std::scoped_lock{ mutex_ };
            hook = before_move_hook_;
        }

        if (hook)
        {
            hook(tor_id, task.cancel_flag.get());
        }

        auto const err = backend_->move(tor_id, task.old_parent, task.parent, task.parent_name, task.cancel_flag.get());

        if (task.on_move)
        {
            dispatch([cb = std::move(task.on_move), tor_id, err]() mutable { std::move(cb)(tor_id, make_error(err)); });
        }

        auto waiting = size_t{ 0U };
        auto wake_count = size_t{ 0U };
        auto notify_drain = false;
        {
            auto const lock = std::scoped_lock{ mutex_ };
            active_move_.reset();
            waiting = waiting_workers_;
            wake_count = count_runnable_wakeups_locked(waiting);
            if (auto const iter = torrent_move_pending_.find(tor_id); iter != std::end(torrent_move_pending_))
            {
                if (--iter->second == 0U)
                {
                    torrent_move_pending_.erase(iter);
                    notify_drain = true;
                }
            }
            if (--total_move_pending_ == 0U)
            {
                notify_drain = true;
            }
        }

        notify_workers(wake_count, waiting);

        if (notify_drain)
        {
            drain_cv_.notify_all();
        }
    }

    void worker_loop()
    {
        for (;;)
        {
            auto next = std::optional<Task>{};
            {
                auto lock = std::unique_lock{ mutex_ };
                auto waited = false;
                for (;;)
                {
                    if ((next = pop_next_runnable_locked()))
                    {
                        break;
                    }

                    if (stopping_ && std::empty(queue_))
                    {
                        return;
                    }

                    if (waited)
                    {
                        empty_worker_wakeups_.fetch_add(1U, std::memory_order_relaxed);
                    }

                    ++waiting_workers_;
                    worker_cv_.wait(lock);
                    --waiting_workers_;
                    waited = true;
                }
            }

            execute_task(std::move(*next));
        }
    }

    void move_worker_loop()
    {
        for (;;)
        {
            auto next = std::optional<Task>{};
            {
                auto lock = std::unique_lock{ mutex_ };
                for (;;)
                {
                    if ((next = pop_next_runnable_move_locked()))
                    {
                        break;
                    }

                    if (stopping_ && std::empty(move_queue_))
                    {
                        return;
                    }

                    move_cv_.wait(lock);
                }
            }

            execute_move(std::move(*next));
        }
    }

    void drain_torrent_io(tr_torrent_id_t const tor_id)
    {
        if (worker_count_ == 0U)
        {
            return;
        }

        auto lock = std::unique_lock{ mutex_ };
        drain_cv_.wait(lock, [this, tor_id]() { return !torrent_io_pending_.contains(tor_id); });
    }

    void drain_torrent_all(tr_torrent_id_t const tor_id)
    {
        if (worker_count_ == 0U)
        {
            return;
        }

        auto lock = std::unique_lock{ mutex_ };
        drain_cv_.wait(
            lock,
            [this, tor_id]() { return !torrent_io_pending_.contains(tor_id) && !torrent_move_pending_.contains(tor_id); });
    }

    void drain_all()
    {
        if (worker_count_ == 0U)
        {
            return;
        }

        auto lock = std::unique_lock{ mutex_ };
        drain_cv_.wait(lock, [this]() { return total_io_pending_ == 0U && total_move_pending_ == 0U; });
    }

    static constexpr size_t MaxScanDepth = 64U;

    std::unique_ptr<Backend> backend_;
    PostCallback post_callback_;
    size_t const worker_count_;

    std::mutex mutex_;
    std::condition_variable worker_cv_;
    std::condition_variable move_cv_;
    std::condition_variable drain_cv_;
    std::deque<Task> queue_;
    std::deque<Task> move_queue_;
    std::vector<ActiveTask> active_;
    std::optional<ActiveMove> active_move_;
    std::unordered_map<tr_torrent_id_t, size_t> torrent_io_pending_;
    std::unordered_map<tr_torrent_id_t, size_t> torrent_move_pending_;
    size_t total_io_pending_ = 0U;
    size_t total_move_pending_ = 0U;
    size_t waiting_workers_ = 0U;
    uint64_t next_seq_ = 1U;
    bool stopping_ = false;
    MoveHook before_move_hook_;
    std::atomic<uint64_t> local_enqueued_write_bytes_{ 0U };
    std::atomic<uint64_t> empty_worker_wakeups_{ 0U };

    std::vector<std::thread> workers_;
    std::thread move_worker_;
};

namespace
{
[[nodiscard]] constexpr bool supports_concurrent_positional_io() noexcept
{
#if defined(_WIN32)
    return false;
#elif defined(__APPLE__)
    return true;
#elif defined(__UCLIBC__) && !TR_UCLIBC_CHECK_VERSION(0, 9, 28)
    return false;
#elif defined(HAVE_PREAD) && defined(HAVE_PWRITE)
    return true;
#else
    return false;
#endif
}

[[nodiscard]] size_t clamp_file_io_workers(size_t const worker_count)
{
    if (!supports_concurrent_positional_io() && worker_count > 1U)
    {
        tr_logAddWarn(
            "Concurrent positional file I/O (pread/pwrite) is unavailable on this platform; limiting LocalData workers to 1");
        return 1U;
    }

    return worker_count;
}
} // namespace

LocalData::LocalData(
    tr_torrents const& torrents,
    tr_open_files& open_files,
    size_t worker_count,
    PostCallback post_callback)
    : impl_{ std::make_unique<Impl>(
          std::make_unique<DefaultBackend>(torrents, open_files),
          clamp_file_io_workers(worker_count),
          std::move(post_callback)) }
{
}

LocalData::LocalData(std::unique_ptr<Backend> backend, size_t worker_count, PostCallback post_callback)
    : impl_{ std::make_unique<Impl>(std::move(backend), worker_count, std::move(post_callback)) }
{
}

LocalData::~LocalData() = default;

void LocalData::read(tr_torrent_id_t const id, tr_byte_span_t const byte_span, OnRead on_read)
{
    impl_->read(id, byte_span, std::move(on_read));
}

void LocalData::test_piece(tr_torrent_id_t const id, tr_piece_index_t const piece, OnTest on_test)
{
    impl_->test_piece(id, piece, std::move(on_test));
}

void LocalData::write(
    tr_torrent_id_t const id,
    tr_byte_span_t const byte_span,
    std::unique_ptr<BlockData> data,
    OnWrite on_write)
{
    impl_->write(id, byte_span, std::move(data), std::move(on_write));
}

void LocalData::close_torrent(tr_torrent_id_t const tor_id)
{
    impl_->close_torrent(tor_id);
}

void LocalData::close_file(tr_torrent_id_t const tor_id, tr_file_index_t const file_num)
{
    impl_->close_file(tor_id, file_num);
}

void LocalData::close_all()
{
    impl_->close_all();
}

void LocalData::move(
    tr_torrent_id_t const id,
    std::string_view const old_parent,
    std::string_view const parent,
    std::string_view const parent_name,
    OnMove on_move)
{
    impl_->move(id, old_parent, parent, parent_name, std::move(on_move));
}

void LocalData::cancel_moves(tr_torrent_id_t const tor_id)
{
    impl_->cancel_moves(tor_id);
}

void LocalData::set_before_move_hook(MoveHook hook)
{
    impl_->set_before_move_hook(std::move(hook));
}

void LocalData::remove(tr_torrent_id_t const id, tr_torrent_remove_func remove_func)
{
    impl_->remove(id, std::move(remove_func));
}

void LocalData::rename(
    tr_torrent_id_t const id,
    std::string_view const oldpath,
    std::string_view const newname,
    tr_torrent_rename_done_func callback)
{
    impl_->rename(id, oldpath, newname, std::move(callback));
}

void LocalData::shutdown()
{
    impl_->shutdown();
}

bool LocalData::supports_concurrent_file_io() noexcept
{
    return supports_concurrent_positional_io();
}

size_t LocalData::default_worker_count() noexcept
{
    auto count = size_t{};
    if (auto const env = tr_env_get_string("TR_IO_WORKERS"); !std::empty(env))
    {
        char* end = nullptr;
        auto const parsed = std::strtol(env.c_str(), &end, 10);
        if (end != env.c_str() && *end == '\0' && parsed >= 0L)
        {
            count = std::clamp<size_t>(static_cast<size_t>(parsed), 0U, 16U);
            return clamp_file_io_workers(count);
        }
    }

    auto const hw = std::thread::hardware_concurrency();
    count = hw == 0U ? 2U : std::clamp<size_t>(hw, 2U, 4U);
    return clamp_file_io_workers(count);
}

size_t LocalData::worker_count() const noexcept
{
    return impl_->worker_count();
}

uint64_t LocalData::pending_write_bytes() const noexcept
{
    return impl_->pending_write_bytes();
}

uint64_t LocalData::empty_worker_wakeups() const noexcept
{
    return impl_->empty_worker_wakeups();
}

uint64_t LocalData::enqueued_write_bytes() noexcept
{
    return global_enqueued_write_bytes_.load(std::memory_order_relaxed);
}

} // namespace tr
