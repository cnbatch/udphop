#include <algorithm>
#include <bit>
#include <chrono>
#include <memory>
#include <limits>
#include <random>
#include <thread>
#include "connections.hpp"

using namespace std::chrono;
using namespace std::literals;

int64_t right_now()
{
	auto right_now = std::chrono::system_clock::now();
	return std::chrono::duration_cast<std::chrono::seconds>(right_now.time_since_epoch()).count();
}

namespace packet
{
	uint64_t htonll(uint64_t value) noexcept
	{
		if constexpr (std::endian::native == std::endian::little)
		{
			const uint32_t high_part = htonl(static_cast<uint32_t>(value >> 32));
			const uint32_t low_part = htonl(static_cast<uint32_t>(value & 0xFFFFFFFFLL));
			uint64_t converted_value = (static_cast<uint64_t>(low_part) << 32) | high_part;
			return converted_value;
		}
		else return value;
	}

	uint64_t ntohll(uint64_t value) noexcept
	{
		// Check the endianness
		if constexpr (std::endian::native == std::endian::little)
		{
			const uint32_t high_part = ntohl(static_cast<uint32_t>(value >> 32));
			const uint32_t low_part = ntohl(static_cast<uint32_t>(value & 0xFFFFFFFFLL));
			uint64_t converted_value = (static_cast<uint64_t>(low_part) << 32) | high_part;
			return converted_value;
		}
		else return value;
	}

	int64_t htonll(int64_t value) noexcept
	{
		return ((int64_t)htonll((uint64_t)value));
	}

	int64_t ntohll(int64_t value) noexcept
	{
		return ((int64_t)ntohll((uint64_t)value));
	}

	uint16_t little_endian_to_host(uint16_t value) noexcept
	{
		if constexpr (std::endian::native == std::endian::big)
			return (value >> 8) | (value << 8);
		else return value;
	}

	uint16_t host_to_little_endian(uint16_t value) noexcept
	{
		return little_endian_to_host(value);
	}

	uint32_t little_endian_to_host(uint32_t value) noexcept
	{
		if constexpr (std::endian::native == std::endian::big)
		{
			const uint16_t high_part = little_endian_to_host(static_cast<uint16_t>(value >> 16));
			const uint16_t low_part = little_endian_to_host(static_cast<uint16_t>(value & 0xFFFF));
			uint32_t converted_value = (static_cast<uint32_t>(low_part) << 16) | high_part;
			return converted_value;
		}
		else return value;
	}

	uint32_t host_to_little_endian(uint32_t value) noexcept
	{
		if constexpr (std::endian::native == std::endian::big)
		{
			const uint16_t high_part = host_to_little_endian(static_cast<uint16_t>(value >> 16));
			const uint16_t low_part = host_to_little_endian(static_cast<uint16_t>(value & 0xFFFF));
			uint32_t converted_value = (static_cast<uint32_t>(low_part) << 16) | high_part;
			return converted_value;
		}
		else return value;
	}

	uint64_t little_endian_to_host(uint64_t value) noexcept
	{
		if constexpr (std::endian::native == std::endian::big)
		{
			const uint32_t high_part = little_endian_to_host(static_cast<uint32_t>(value >> 32));
			const uint32_t low_part = little_endian_to_host(static_cast<uint32_t>(value & 0xFFFFFFFFLL));
			uint64_t converted_value = (static_cast<uint64_t>(low_part) << 32) | high_part;
			return converted_value;
		}
		else return value;
	}

	uint64_t host_to_little_endian(uint64_t value) noexcept
	{
		if constexpr (std::endian::native == std::endian::big)
		{
			const uint32_t high_part = host_to_little_endian(static_cast<uint32_t>(value >> 32));
			const uint32_t low_part = host_to_little_endian(static_cast<uint32_t>(value & 0xFFFFFFFFLL));
			uint64_t converted_value = (static_cast<uint64_t>(low_part) << 32) | high_part;
			return converted_value;
		}
		else return value;
	}

	int16_t little_endian_to_host(int16_t value) noexcept
	{
		return ((int16_t)little_endian_to_host((uint16_t)value));
	}

	int16_t host_to_little_endian(int16_t value) noexcept
	{
		return ((int16_t)host_to_little_endian((uint16_t)value));
	}

	int32_t little_endian_to_host(int32_t value) noexcept
	{
		return ((int32_t)little_endian_to_host((uint32_t)value));
	}

	int32_t host_to_little_endian(int32_t value) noexcept
	{
		return ((int32_t)host_to_little_endian((uint32_t)value));
	}

	int64_t little_endian_to_host(int64_t value) noexcept
	{
		return ((int64_t)little_endian_to_host((uint64_t)value));
	}

	int64_t host_to_little_endian(int64_t value) noexcept
	{
		return ((int64_t)host_to_little_endian((uint64_t)value));
	}
}

int64_t time_gap_of_ingress_receive(udp_mappings *ptr)
{
	return right_now() - ptr->last_ingress_receive_time.load();
}

int64_t time_gap_of_ingress_send(udp_mappings *ptr)
{
	return right_now() - ptr->last_ingress_send_time.load();
}

int64_t time_gap_of_egress_receive(udp_mappings *ptr)
{
	return right_now() - ptr->last_egress_receive_time.load();
}

int64_t time_gap_of_egress_send(udp_mappings *ptr)
{
	return right_now() - ptr->last_ingress_send_time.load();
}

void fec_control_data::fec_snd_append(const uint8_t *data, size_t data_size)
{
	if (data == nullptr || data_size == 0)
		return;
	fec_snd_cache.insert(fec_snd_cache.end(), data, data + data_size);
	fec_snd_packet_sizes.emplace_back(data_size);
}

void fec_control_data::fec_snd_clear()
{
	fec_snd_cache.clear();
	fec_snd_packet_sizes.clear();
}

fec_rcv_group *fec_control_data::fec_rcv_insert(uint32_t fec_sn, uint8_t fec_sub_sn, const uint8_t *fec_data_ptr, size_t fec_data_size, uint8_t max_fec_data_count, uint16_t total_fec_count)
{
	if (fec_sub_sn >= total_fec_count || max_fec_data_count == 0 || fec_data_ptr == nullptr)
		return nullptr;

	if (!fec_rcv_initialized)
	{
		fec_rcv_initialized = true;
		fec_rcv_latest_sn = fec_sn;
		fec_rcv_group &slot = fec_rcv_cache[fec_sn % FEC_RCV_WINDOW_SIZE];
		slot.reset(fec_sn, total_fec_count);
	}
	else
	{
		if (int64_t diff = (int64_t)fec_sn - (int64_t)fec_rcv_latest_sn; diff > 0)
		{
			for (fec_rcv_group &slot : fec_rcv_cache)
			{
				if (slot.active && (int64_t)fec_sn - (int64_t)slot.sn > FEC_WAITS)
					slot.active = false;
			}
			fec_rcv_latest_sn = fec_sn;
		}
		else if ((int64_t)fec_rcv_latest_sn - (int64_t)fec_sn > FEC_WAITS)
		{
			return nullptr;
		}
	}

	fec_rcv_group &slot = fec_rcv_cache[fec_sn % FEC_RCV_WINDOW_SIZE];
	if (!slot.active || slot.sn != fec_sn)
		slot.reset(fec_sn, total_fec_count);

	if (slot.restored || slot.received_flags[fec_sub_sn] != 0)
		return &slot;

	std::vector<uint8_t> &target_vec = slot.shares[fec_sub_sn];
	if (fec_sub_sn < max_fec_data_count)
	{
		size_t packed_size = constant_values::fec_container_header + fec_data_size;
		target_vec.resize(packed_size);
		fec_container *fec_packet = (fec_container *)target_vec.data();
		fec_packet->data_length = htons((uint16_t)fec_data_size);
		if (fec_data_size > 0)
			std::copy_n(fec_data_ptr, fec_data_size, fec_packet->data);
		slot.max_share_size = std::max(slot.max_share_size, packed_size);
		slot.original_received_count++;
	}
	else
	{
		target_vec.resize(fec_data_size);
		if (fec_data_size > 0)
			std::copy_n(fec_data_ptr, fec_data_size, target_vec.data());
		slot.max_share_size = std::max(slot.max_share_size, fec_data_size);
	}

	slot.received_flags[fec_sub_sn] = 1;
	slot.received_count++;
	return &slot;
}

std::pair<std::map<size_t, const uint8_t *>, size_t> fec_rcv_prepare_decode(fec_rcv_group &group)
{
	size_t align_length = group.max_share_size;
	std::map<size_t, const uint8_t *> array_data;
	for (size_t i = 0; i < group.shares.size(); ++i)
	{
		if (group.received_flags[i] == 0)
			continue;
		if (group.shares[i].size() < align_length)
			group.shares[i].resize(align_length, 0);
		array_data.emplace(i, group.shares[i].data());
	}
	return { std::move(array_data), align_length };
}
