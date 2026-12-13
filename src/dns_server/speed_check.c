/*************************************************************************
 *
 * Copyright (C) 2018-2025 Ruilin Peng (Nick) <pymumu@gmail.com>.
 *
 * smartdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * smartdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "speed_check.h"
#include "address.h"
#include "dns_server.h"
#include "dualstack.h"
#include "request.h"

#include "smartdns/fast_ping.h"
#include "../fast_ping/fast_ping.h"
#include "../fast_ping/ping_host.h"
#include <errno.h>
#include <string.h>

static void _dns_server_ping_userptr_get(void *userptr)
{
	_dns_server_request_get((struct dns_request *)userptr);
}

static void _dns_server_ping_userptr_put(void *userptr)
{
	_dns_server_request_release((struct dns_request *)userptr);
}

struct dns_ping_waiter {
	struct list_head list;
	struct dns_request *request;
};

struct dns_ping_ip_entry {
	struct hlist_node node;
	struct list_head expire;
	struct list_head waiters;
	PING_TYPE type;
	char ip[DNS_MAX_CNAME_LEN];
	unsigned long expire_tick;
	struct ping_host_struct *ping_host;
};

static void _dns_server_ping_ip_waiter_release(struct list_head *waiters)
{
	struct dns_ping_waiter *waiter = NULL;
	struct dns_ping_waiter *tmp = NULL;

	list_for_each_entry_safe(waiter, tmp, waiters, list)
	{
		list_del_init(&waiter->list);
		_dns_server_request_release(waiter->request);
		free(waiter);
	}
}

static void _dns_server_ping_ip_entry_unlink(struct dns_ping_ip_entry *entry)
{
	hash_del(&entry->node);
	list_del_init(&entry->expire);
	server.ping_ip_pool.num--;
}

static void _dns_server_ping_ip_entry_free(struct dns_ping_ip_entry *entry)
{
	_dns_server_ping_ip_waiter_release(&entry->waiters);
	if (entry->ping_host != NULL) {
		_fast_ping_host_put(entry->ping_host);
	}
	free(entry);
}

static void _dns_server_ping_ip_expire(unsigned long now)
{
	struct dns_ping_ip_entry *entry = NULL;
	struct dns_ping_ip_entry *tmp = NULL;

	list_for_each_entry_safe(entry, tmp, &server.ping_ip_pool.expire_list, expire)
	{
		if ((long)(now - entry->expire_tick) < 0) {
			break;
		}

		_dns_server_ping_ip_entry_unlink(entry);
		_dns_server_ping_ip_entry_free(entry);
	}
}

static int _dns_server_ping_ip_add(const char *ip, PING_TYPE type, struct ping_host_struct *ping_host)
{
	struct dns_ping_ip_entry *entry = NULL;
	uint32_t key = 0;
	unsigned long now = get_tick_count();
	int max_num = dns_conf.max_query_limit;

	pthread_mutex_lock(&server.ping_ip_pool.lock);
	_dns_server_ping_ip_expire(now);

	key = hash_string(ip);
	key = jhash(&type, sizeof(type), key);
	hash_for_each_possible(server.ping_ip_pool.map, entry, node, key)
	{
		if (entry->type != type || strncmp(entry->ip, ip, DNS_MAX_CNAME_LEN) != 0) {
			continue;
		}
		pthread_mutex_unlock(&server.ping_ip_pool.lock);
		return 1;
	}

	if (max_num > 0 && server.ping_ip_pool.num >= max_num) {
		pthread_mutex_unlock(&server.ping_ip_pool.lock);
		return -1;
	}

	entry = zalloc(1, sizeof(*entry));
	if (entry == NULL) {
		pthread_mutex_unlock(&server.ping_ip_pool.lock);
		return -1;
	}
	entry->type = type;
	entry->ping_host = ping_host;
	_fast_ping_host_get(ping_host);
	safe_strncpy(entry->ip, ip, DNS_MAX_CNAME_LEN);
	entry->expire_tick = now + DNS_PING_TIMEOUT;
	INIT_HLIST_NODE(&entry->node);
	INIT_LIST_HEAD(&entry->expire);
	INIT_LIST_HEAD(&entry->waiters);
	hash_add(server.ping_ip_pool.map, &entry->node, key);
	list_add_tail(&entry->expire, &server.ping_ip_pool.expire_list);
	server.ping_ip_pool.num++;
	pthread_mutex_unlock(&server.ping_ip_pool.lock);
	return 0;
}

static int _dns_server_ping_ip_attach(const char *ip, PING_TYPE type, struct dns_request *request)
{
	struct dns_ping_ip_entry *entry = NULL;
	struct dns_ping_waiter *waiter = NULL;
	uint32_t key = hash_string(ip);
	int ret = -1;

	key = jhash(&type, sizeof(type), key);
	pthread_mutex_lock(&server.ping_ip_pool.lock);
	hash_for_each_possible(server.ping_ip_pool.map, entry, node, key)
	{
		if (entry->type != type || strncmp(entry->ip, ip, DNS_MAX_CNAME_LEN) != 0) {
			continue;
		}
		waiter = zalloc(1, sizeof(*waiter));
		if (waiter != NULL) {
			waiter->request = request;
			INIT_LIST_HEAD(&waiter->list);
			list_add_tail(&waiter->list, &entry->waiters);
			ret = 0;
		}
		break;
	}
	pthread_mutex_unlock(&server.ping_ip_pool.lock);
	return ret;
}

static void _dns_server_ping_ip_remove(const char *ip, PING_TYPE type)
{
	struct dns_ping_ip_entry *entry = NULL;
	uint32_t key = hash_string(ip);

	key = jhash(&type, sizeof(type), key);
	pthread_mutex_lock(&server.ping_ip_pool.lock);
	hash_for_each_possible(server.ping_ip_pool.map, entry, node, key)
	{
		if (entry->type != type || strncmp(entry->ip, ip, DNS_MAX_CNAME_LEN) != 0) {
			continue;
		}
		_dns_server_ping_ip_entry_unlink(entry);
		_dns_server_ping_ip_entry_free(entry);
		break;
	}
	pthread_mutex_unlock(&server.ping_ip_pool.lock);
}

static void _dns_server_ping_ip_remove_by_host(struct ping_host_struct *ping_host)
{
	struct dns_ping_ip_entry *entry = NULL;
	struct dns_ping_ip_entry *tmp = NULL;

	pthread_mutex_lock(&server.ping_ip_pool.lock);
	list_for_each_entry_safe(entry, tmp, &server.ping_ip_pool.expire_list, expire)
	{
		if (entry->ping_host != ping_host) {
			continue;
		}
		_dns_server_ping_ip_entry_unlink(entry);
		_dns_server_ping_ip_entry_free(entry);
		break;
	}
	pthread_mutex_unlock(&server.ping_ip_pool.lock);
}

void _dns_server_ping_ip_pool_remove_all(void)
{
	struct dns_ping_ip_entry *entry = NULL;
	struct dns_ping_ip_entry *tmp = NULL;

	pthread_mutex_lock(&server.ping_ip_pool.lock);
	list_for_each_entry_safe(entry, tmp, &server.ping_ip_pool.expire_list, expire)
	{
		_dns_server_ping_ip_entry_unlink(entry);
		_dns_server_ping_ip_entry_free(entry);
	}
	pthread_mutex_unlock(&server.ping_ip_pool.lock);
}

static void _dns_server_ping_result(struct ping_host_struct *ping_host, const char *host, FAST_PING_RESULT result,
									struct sockaddr *addr, socklen_t addr_len, int seqno, int ttl, struct timeval *tv,
									int error, void *userptr);

static PING_TYPE _dns_server_ping_type_from_fast(FAST_PING_TYPE type)
{
	switch (type) {
	case FAST_PING_ICMP:
	case FAST_PING_ICMP6:
		return PING_TYPE_ICMP;
	case FAST_PING_TCP:
		return PING_TYPE_TCP;
	case FAST_PING_TCP_SYN:
		return PING_TYPE_TCP_SYN;
	default:
		return 0;
	}
}

static void _dns_server_ping_ip_fanout(FAST_PING_TYPE fast_type, const char *host, FAST_PING_RESULT result,
									   struct sockaddr *addr, socklen_t addr_len, unsigned int seqno, int ttl,
									   struct timeval *tv, int error)
{
	struct dns_ping_ip_entry *entry = NULL;
	struct dns_ping_waiter *waiter = NULL;
	struct dns_ping_waiter *tmp = NULL;
	PING_TYPE type = _dns_server_ping_type_from_fast(fast_type);
	uint32_t key = 0;
	LIST_HEAD(list);

	if (type == 0) {
		return;
	}

	key = hash_string(host);
	key = jhash(&type, sizeof(type), key);
	pthread_mutex_lock(&server.ping_ip_pool.lock);
	hash_for_each_possible(server.ping_ip_pool.map, entry, node, key)
	{
		if (entry->type != type || strncmp(entry->ip, host, DNS_MAX_CNAME_LEN) != 0) {
			continue;
		}
		list_for_each_entry_safe(waiter, tmp, &entry->waiters, list)
		{
			list_del_init(&waiter->list);
			list_add_tail(&waiter->list, &list);
		}
		break;
	}
	pthread_mutex_unlock(&server.ping_ip_pool.lock);

	list_for_each_entry_safe(waiter, tmp, &list, list)
	{
		_dns_server_ping_result(NULL, host, result, addr, addr_len, seqno, ttl, tv, error, waiter->request);
		_dns_server_request_release(waiter->request);
		list_del_init(&waiter->list);
		free(waiter);
	}
}

static void _dns_server_ping_result(struct ping_host_struct *ping_host, const char *host, FAST_PING_RESULT result,
									struct sockaddr *addr, socklen_t addr_len, int seqno, int ttl, struct timeval *tv,
									int error, void *userptr)
{
	struct dns_request *request = userptr;
	int may_complete = 0;
	int threshold = 100;
	struct dns_ip_address *addr_map = NULL;
	int last_rtt = 0;

	if (request == NULL) {
		return;
	}

	if (ping_host != NULL) {
		_dns_server_ping_ip_fanout(ping_host->type, host, result, addr, addr_len, seqno, ttl, tv, error);
		if (result == PING_RESULT_END || result == PING_RESULT_ERROR) {
			_dns_server_ping_ip_remove_by_host(ping_host);
		}
	}

	last_rtt = request->ping_time;
	if (result == PING_RESULT_END) {
		if (ping_host != NULL) {
			_fast_ping_stop_task(ping_host);
		}
		return;
	} else if (result == PING_RESULT_TIMEOUT) {
		tlog(TLOG_DEBUG, "ping %s timeout", host);
		goto out;
		return;
	} else if (result == PING_RESULT_ERROR) {
		if (addr->sa_family != AF_INET6) {
			return;
		}

		if (is_ipv6_ready == 1 && (error == EADDRNOTAVAIL || error == EAFNOSUPPORT || error == EACCES)) {
			if (is_private_addr_sockaddr(addr, addr_len) == 0) {
				is_ipv6_ready = 0;
				tlog(TLOG_WARN, "IPV6 is not ready, disable all ipv6 feature, recheck after %ds",
					 IPV6_READY_CHECK_TIME);
			}
		}
		return;
	}

	int rtt = tv->tv_sec * 10000 + tv->tv_usec / 100;
	if (rtt == 0) {
		rtt = 1;
	}

	if (result == PING_RESULT_RESPONSE) {
		tlog(TLOG_DEBUG, "from %s: seq=%d time=%d, lasttime=%d id=%d", host, seqno, rtt, last_rtt, request->id);
	} else {
		tlog(TLOG_DEBUG, "from %s: seq=%d timeout, id=%d", host, seqno, request->id);
	}

	switch (addr->sa_family) {
	case AF_INET: {
		struct sockaddr_in *addr_in = NULL;
		addr_in = (struct sockaddr_in *)addr;
		addr_map = _dns_ip_address_get(request, (unsigned char *)&addr_in->sin_addr.s_addr, DNS_T_A);
		if (addr_map) {
			addr_map->ping_time = rtt;
		}

		if (request->ping_time > rtt || request->ping_time == -1) {
			memcpy(request->ip_addr, &addr_in->sin_addr.s_addr, 4);
			request->ip_addr_type = DNS_T_A;
			request->ping_time = rtt;
			request->has_cname = 0;
			request->has_ip = 1;
			if (addr_map && addr_map->cname[0] != 0) {
				request->has_cname = 1;
				safe_strncpy(request->cname, addr_map->cname, DNS_MAX_CNAME_LEN);
			} else {
				request->has_cname = 0;
			}
		}

		if (request->qtype == DNS_T_AAAA && request->dualstack_selection) {
			if (request->ping_time < 0 && request->has_soa == 0) {
				return;
			}
		}

		if (request->qtype == DNS_T_A || request->qtype == DNS_T_HTTPS) {
			request->has_ping_result = 1;
		}
	} break;
	case AF_INET6: {
		struct sockaddr_in6 *addr_in6 = NULL;
		addr_in6 = (struct sockaddr_in6 *)addr;
		if (IN6_IS_ADDR_V4MAPPED(&addr_in6->sin6_addr)) {
			addr_map = _dns_ip_address_get(request, addr_in6->sin6_addr.s6_addr + 12, DNS_T_A);
			if (addr_map) {
				addr_map->ping_time = rtt;
			}

			if (request->ping_time > rtt || request->ping_time == -1) {
				request->ping_time = rtt;
				request->has_cname = 0;
				request->has_ip = 1;
				memcpy(request->ip_addr, addr_in6->sin6_addr.s6_addr, 16);
				request->ip_addr_type = DNS_T_A;
				if (addr_map && addr_map->cname[0] != 0) {
					request->has_cname = 1;
					safe_strncpy(request->cname, addr_map->cname, DNS_MAX_CNAME_LEN);
				} else {
					request->has_cname = 0;
				}
			}

			if (request->qtype == DNS_T_A || request->qtype == DNS_T_HTTPS) {
				request->has_ping_result = 1;
			}
		} else {
			addr_map = _dns_ip_address_get(request, addr_in6->sin6_addr.s6_addr, DNS_T_AAAA);
			if (addr_map) {
				addr_map->ping_time = rtt;
			}

			if (request->ping_time > rtt || request->ping_time == -1) {
				request->ping_time = rtt;
				request->has_cname = 0;
				request->has_ip = 1;
				memcpy(request->ip_addr, addr_in6->sin6_addr.s6_addr, 16);
				request->ip_addr_type = DNS_T_AAAA;
				if (addr_map && addr_map->cname[0] != 0) {
					request->has_cname = 1;
					safe_strncpy(request->cname, addr_map->cname, DNS_MAX_CNAME_LEN);
				} else {
					request->has_cname = 0;
				}
			}

			if (request->qtype == DNS_T_AAAA || request->qtype == DNS_T_HTTPS) {
				request->has_ping_result = 1;
			}
		}
	} break;
	default:
		break;
	}

out:
	/* If the ping delay is less than the threshold, the result is returned */
	if (request->ping_time > 0) {
		if (request->ping_time < threshold) {
			may_complete = 1;
		} else if (request->ping_time < (int)(get_tick_count() - request->send_tick)) {
			may_complete = 1;
		}
	}

	/* Get first ping result */
	if (request->response_mode == DNS_RESPONSE_MODE_FIRST_PING_IP && last_rtt == -1 && request->ping_time > 0) {
		may_complete = 1;
	}

	if (may_complete && request->has_ping_result == 1) {
		_dns_server_request_complete(request);
	}
}

static int _dns_server_ping(struct dns_request *request, PING_TYPE type, char *ip, int timeout)
{
	struct ping_host_struct *ping_host = NULL;
	int ret = 0;

	ping_host = _fast_ping_create(type, ip, 1, 0, timeout, _dns_server_ping_result, request,
								  _dns_server_ping_userptr_get, _dns_server_ping_userptr_put);
	if (ping_host == NULL) {
		return -1;
	}

	ret = _dns_server_ping_ip_add(ip, type, ping_host);
	if (ret < 0) {
		_fast_ping_release_handle(ping_host);
		return -1;
	}
	if (ret > 0) {
		_fast_ping_release_handle(ping_host);
		if (_dns_server_ping_ip_attach(ip, type, request) == 0) {
			return 0;
		}
		_dns_server_request_release(request);
		return 0;
	}

	if (_fast_ping_activate(ping_host) != 0) {
		_fast_ping_release_handle(ping_host);
		_dns_server_ping_ip_remove(ip, type);
		return -1;
	}

	_fast_ping_release_handle(ping_host);
	_dns_server_request_release(request);
	return 0;
}

int _dns_server_check_speed(struct dns_request *request, char *ip)
{
	char tcp_ip[DNS_MAX_CNAME_LEN] = {0};
	int port = 80;
	int type = DOMAIN_CHECK_NONE;
	int order = request->check_order;
	int ping_timeout = DNS_PING_TIMEOUT;
	unsigned long now = get_tick_count();

	if (order >= DOMAIN_CHECK_NUM || request->check_order_list == NULL) {
		return -1;
	}

	if (request->passthrough) {
		return -1;
	}

	ping_timeout = ping_timeout - (now - request->send_tick);
	switch (request->response_mode) {
	case DNS_RESPONSE_MODE_FIRST_PING_IP:
		if (ping_timeout > 200) {
			ping_timeout = 200;
		}
		break;
	case DNS_RESPONSE_MODE_FASTEST_IP:
		if (ping_timeout > DNS_PING_TIMEOUT) {
			ping_timeout = DNS_PING_TIMEOUT;
		} else if (ping_timeout < 200) {
			ping_timeout = 200;
		}
		break;
	case DNS_RESPONSE_MODE_FASTEST_RESPONSE:
		if (ping_timeout < 200) {
			ping_timeout = 200;
		}
		break;
	default:
		break;
	}

	if (ping_timeout < 200) {
		ping_timeout = 200;
	}

	port = request->check_order_list->orders[order].tcp_port;
	type = request->check_order_list->orders[order].type;
	switch (type) {
	case DOMAIN_CHECK_ICMP:
		tlog(TLOG_DEBUG, "ping %s with icmp, order: %d, timeout: %d", ip, order, ping_timeout);
		return _dns_server_ping(request, PING_TYPE_ICMP, ip, ping_timeout);
		break;
	case DOMAIN_CHECK_TCP:
		snprintf(tcp_ip, sizeof(tcp_ip), "%s:%d", ip, port);
		tlog(TLOG_DEBUG, "ping %s with tcp, order: %d, timeout: %d", tcp_ip, order, ping_timeout);
		return _dns_server_ping(request, PING_TYPE_TCP, tcp_ip, ping_timeout);
		break;
	case DOMAIN_CHECK_TCP_SYN:
		snprintf(tcp_ip, sizeof(tcp_ip), "%s:%d", ip, port);
		tlog(TLOG_DEBUG, "ping %s with tcp-syn, order: %d, timeout: %d", tcp_ip, order, ping_timeout);
		return _dns_server_ping(request, PING_TYPE_TCP_SYN, tcp_ip, ping_timeout);
		break;
	default:
		break;
	}

	return -1;
}

int _dns_server_second_ping_check(struct dns_request *request)
{
	struct dns_ip_address *addr_map = NULL;
	unsigned long bucket = 0;
	char ip[DNS_MAX_CNAME_LEN] = {0};
	int ret = -1;

	if (request->has_ping_result) {
		return ret;
	}

	/* start tcping */
	pthread_mutex_lock(&request->ip_map_lock);
	hash_for_each(request->ip_map, bucket, addr_map, node)
	{
		switch (addr_map->addr_type) {
		case DNS_T_A: {
			_dns_server_request_get(request);
			snprintf(ip, sizeof(ip), "%d.%d.%d.%d", addr_map->ip_addr[0], addr_map->ip_addr[1], addr_map->ip_addr[2],
					 addr_map->ip_addr[3]);
			ret = _dns_server_check_speed(request, ip);
			if (ret != 0) {
				_dns_server_request_release(request);
			}
		} break;
		case DNS_T_AAAA: {
			_dns_server_request_get(request);
			snprintf(ip, sizeof(ip), "[%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x:%.2x%.2x]",
					 addr_map->ip_addr[0], addr_map->ip_addr[1], addr_map->ip_addr[2], addr_map->ip_addr[3],
					 addr_map->ip_addr[4], addr_map->ip_addr[5], addr_map->ip_addr[6], addr_map->ip_addr[7],
					 addr_map->ip_addr[8], addr_map->ip_addr[9], addr_map->ip_addr[10], addr_map->ip_addr[11],
					 addr_map->ip_addr[12], addr_map->ip_addr[13], addr_map->ip_addr[14], addr_map->ip_addr[15]);
			ret = _dns_server_check_speed(request, ip);
			if (ret != 0) {
				_dns_server_request_release(request);
			}
		} break;
		default:
			break;
		}
	}
	pthread_mutex_unlock(&request->ip_map_lock);

	return ret;
}
