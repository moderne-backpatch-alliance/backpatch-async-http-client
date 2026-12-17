/*
 * Copyright (c) 2017 AsyncHttpClient Project. All rights reserved.
 *
 * This program is licensed to you under the Apache License Version 2.0,
 * and you may not use this file except in compliance with the Apache License Version 2.0.
 * You may obtain a copy of the Apache License Version 2.0 at
 *     http://www.apache.org/licenses/LICENSE-2.0.
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the Apache License Version 2.0 is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Apache License Version 2.0 for the specific language governing permissions and limitations there under.
 */

package org.asynchttpclient.cookie;

import io.netty.handler.codec.http.cookie.Cookie;
import io.netty.util.NetUtil;
import org.asynchttpclient.uri.Uri;
import org.asynchttpclient.util.Assertions;
import org.asynchttpclient.util.MiscUtils;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;
import java.util.stream.Collectors;

public final class ThreadSafeCookieStore implements CookieStore {

  private final Map<String, Map<CookieKey, StoredCookie>> cookieJar = new ConcurrentHashMap<>();
  private final AtomicInteger counter = new AtomicInteger();

  @Override
  public void add(Uri uri, Cookie cookie) {
    String thisRequestDomain = requestDomain(uri);
    String thisRequestPath = requestPath(uri);

    add(thisRequestDomain, thisRequestPath, uri.isSecured(), isSecureContext(uri, thisRequestDomain), cookie);
  }

  @Override
  public List<Cookie> get(Uri uri) {
    String domain = requestDomain(uri);
    return get(domain, requestPath(uri), uri.isSecured(), isSecureContext(uri, domain));
  }

  @Override
  public List<Cookie> getAll() {
    List<Cookie> result = cookieJar
            .values()
            .stream()
            .flatMap(map -> map.values().stream())
            .filter(pair -> !hasCookieExpired(pair.cookie, pair.createdAt))
            .map(pair -> pair.cookie)
            .collect(Collectors.toList());

    return result;
  }

  @Override
  public boolean remove(Predicate<Cookie> predicate) {
    final boolean[] removed = {false};
    cookieJar.forEach((key, value) -> {
      if (!removed[0]) {
        removed[0] = value.entrySet().removeIf(v -> predicate.test(v.getValue().cookie));
      }
    });
    if (removed[0]) {
      cookieJar.entrySet().removeIf(entry -> entry.getValue() == null || entry.getValue().isEmpty());
    }
    return removed[0];
  }

  @Override
  public boolean clear() {
    boolean result = !cookieJar.isEmpty();
    cookieJar.clear();
    return result;
  }

  @Override
  public void evictExpired() {
    removeExpired();
  }


  @Override
  public int incrementAndGet() {
    return counter.incrementAndGet();
  }

  @Override
  public int decrementAndGet() {
    return counter.decrementAndGet();
  }

  @Override
  public int count() {
    return counter.get();
  }

  ////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

  public Map<String, Map<CookieKey, StoredCookie>> getUnderlying() {
    return new HashMap<>(cookieJar);
  }

  private String requestDomain(Uri requestUri) {
    return requestUri.getHost().toLowerCase();
  }

  private String requestPath(Uri requestUri) {
    return requestUri.getPath().isEmpty() ? "/" : requestUri.getPath();
  }

  // rfc6265#section-5.2.3
  // Let cookie-domain be the attribute-value without the leading %x2E (".") character.
  private AbstractMap.SimpleEntry<String, Boolean> cookieDomain(String cookieDomain, String requestDomain) {
    if (cookieDomain != null) {
      String normalizedCookieDomain = cookieDomain.toLowerCase();
      return new AbstractMap.SimpleEntry<>(
              (!cookieDomain.isEmpty() && cookieDomain.charAt(0) == '.') ?
                      normalizedCookieDomain.substring(1) :
                      normalizedCookieDomain, false);
    } else
      return new AbstractMap.SimpleEntry<>(requestDomain, true);
  }

  // rfc6265#section-5.2.4
  private String cookiePath(String rawCookiePath, String requestPath) {
    if (MiscUtils.isNonEmpty(rawCookiePath) && rawCookiePath.charAt(0) == '/') {
      return rawCookiePath;
    } else {
      // rfc6265#section-5.1.4
      int indexOfLastSlash = requestPath.lastIndexOf('/');
      if (!requestPath.isEmpty() && requestPath.charAt(0) == '/' && indexOfLastSlash > 0)
        return requestPath.substring(0, indexOfLastSlash);
      else
        return "/";
    }
  }

  private boolean hasCookieExpired(Cookie cookie, long whenCreated) {
    // if not specify max-age, this cookie should be discarded when user agent is to be closed, but it is not expired.
    if (cookie.maxAge() == Cookie.UNDEFINED_MAX_AGE)
      return false;

    if (cookie.maxAge() <= 0)
      return true;

    if (whenCreated > 0) {
      long deltaSecond = (System.currentTimeMillis() - whenCreated) / 1000;
      return deltaSecond > cookie.maxAge();
    } else
      return false;
  }

  // rfc6265#section-5.1.3
  private boolean domainsMatch(String cookieDomain, String requestDomain) {
    return requestDomain.equals(cookieDomain) || requestDomain.endsWith('.' + cookieDomain);
  }

  // rfc6265#section-5.1.4
  private boolean pathsMatch(String cookiePath, String requestPath) {
    return Objects.equals(cookiePath, requestPath) ||
            (requestPath.startsWith(cookiePath) && (cookiePath.charAt(cookiePath.length() - 1) == '/' || requestPath.charAt(cookiePath.length()) == '/'));
  }

  /**
   * https, wss, or plaintext to loopback, as rfc6265bis allows and curl does, so a development server on
   * {@code http://localhost} gets back the Secure cookies it set. It never gets one that came over TLS; see
   * {@link StoredCookie#overTls}.
   */
  private static boolean isSecureContext(Uri uri, String canonicalHost) {
    return uri.isSecured() || isLoopbackHost(canonicalHost);
  }

  /**
   * Exactly {@code localhost}, or a loopback address literal. Parsed, never looked up: {@code 127.0.0.256}
   * is not a literal to the JDK, so it resolves as a name and may go anywhere.
   */
  private static boolean isLoopbackHost(String host) {
    if ("localhost".equals(host)) {
      return true;
    }
    String literal = host.length() > 1 && host.charAt(0) == '[' && host.charAt(host.length() - 1) == ']'
            ? host.substring(1, host.length() - 1) : host;
    byte[] address = NetUtil.createByteArrayFromIpAddressString(literal);
    try {
      return address != null && InetAddress.getByAddress(address).isLoopbackAddress();
    } catch (UnknownHostException e) {
      return false;
    }
  }

  private void add(String requestDomain, String requestPath, boolean requestTls, boolean requestSecure, Cookie cookie) {
    // rfc6265bis section 5.7 step 13: a Secure cookie counts only from a secure context.
    if (cookie.isSecure() && !requestSecure) {
      return;
    }

    AbstractMap.SimpleEntry<String, Boolean> pair = cookieDomain(cookie.domain(), requestDomain);
    String keyDomain = pair.getKey();
    boolean hostOnly = pair.getValue();

    // rfc6265#section-5.3 step 6: ignore a cookie whose Domain attribute is not
    // domain-matched by the request host, otherwise a host can plant cookies for
    // unrelated domains (cookie tossing).
    if (!hostOnly && !domainsMatch(keyDomain, requestDomain)) {
      return;
    }

    String keyPath = cookiePath(cookie.path(), requestPath);
    CookieKey key = new CookieKey(cookie.name().toLowerCase(), keyPath);

    // Step 16: a cookie from plaintext may not overlay a Secure one either; from loopback, only one that came
    // over TLS. Before the expiry branch, so Max-Age=0 cannot delete it.
    if (!requestTls && shadowsSecureCookie(keyDomain, key, requestSecure)) {
      return;
    }

    if (hasCookieExpired(cookie, 0))
      cookieJar.getOrDefault(keyDomain, Collections.emptyMap()).remove(key);
    else {
      final Map<CookieKey, StoredCookie> innerMap = cookieJar.computeIfAbsent(keyDomain, domain -> new ConcurrentHashMap<>());
      innerMap.put(key, new StoredCookie(cookie, hostOnly, cookie.maxAge() != Cookie.UNDEFINED_MAX_AGE, requestSecure, requestTls));
    }
  }

  /**
   * rfc6265bis section 5.7 step 16. The path test is one-way, so a plaintext cookie for {@code /} can still sit
   * beside a Secure one for {@code /account}; the order {@code get} returns them in keeps the Secure one first.
   * Walks the whole jar, since subdomain entries cannot be reached by walking up.
   */
  private boolean shadowsSecureCookie(String cookieDomain, CookieKey newKey, boolean fromLoopback) {
    for (Map.Entry<String, Map<CookieKey, StoredCookie>> domainEntry : cookieJar.entrySet()) {
      String storedDomain = domainEntry.getKey();
      if (!domainsMatch(cookieDomain, storedDomain) && !domainsMatch(storedDomain, cookieDomain)) {
        continue;
      }
      for (Map.Entry<CookieKey, StoredCookie> entry : domainEntry.getValue().entrySet()) {
        CookieKey storedKey = entry.getKey();
        StoredCookie storedCookie = entry.getValue();
        if (storedCookie.cookie.isSecure()
                && (!fromLoopback || storedCookie.overTls)
                && storedKey.name.equals(newKey.name)
                && pathsMatch(storedKey.path, newKey.path)
                && !hasCookieExpired(storedCookie.cookie, storedCookie.createdAt)) {
          return true;
        }
      }
    }
    return false;
  }

  private List<Cookie> get(String domain, String path, boolean tls, boolean secure) {
    boolean exactDomainMatch = true;
    String subDomain = domain;
    List<Map.Entry<CookieKey, StoredCookie>> results = null;

    while (MiscUtils.isNonEmpty(subDomain)) {
      if (results == null) {
        results = new ArrayList<>(4);
      }
      int from = results.size();
      collectStoredCookies(subDomain, path, tls, secure, exactDomainMatch, results);
      if (results.size() - from > 1) {
        results.subList(from, results.size()).sort(LONGER_PATH_FIRST);
      }
      subDomain = DomainUtils.getSubDomain(subDomain);
      exactDomainMatch = false;
    }

    if (results == null || results.isEmpty()) {
      return Collections.emptyList();
    }
    if (results.size() == 1) {
      return Collections.singletonList(results.get(0).getValue().cookie);
    }
    // The order decides which cookie is sent, since addCookieIfUnset keeps only the first of each name:
    // 1. on a secure request, cookies received in a secure context (provenance, not the Secure attribute);
    // 2. the host's own bucket before its parents', so a cookie tossed up to a parent cannot displace a
    //    subdomain's own. The apex's own host-only cookie shares the tossed one's key, so it can be replaced;
    // 3. within a bucket, longer paths first (RFC 6265 section 5.4).
    // One global path sort, as the RFC describes, would break rule 2.
    if (secure) {
      // Stable, so rules 2 and 3 hold within each group.
      results.sort(SECURE_CONTEXT_FIRST);
    }
    List<Cookie> cookies = new ArrayList<>(results.size());
    for (Map.Entry<CookieKey, StoredCookie> entry : results) {
      cookies.add(entry.getValue().cookie);
    }
    return Collections.unmodifiableList(cookies);
  }

  private static final Comparator<Map.Entry<CookieKey, StoredCookie>> SECURE_CONTEXT_FIRST =
          Comparator.comparingInt(entry -> entry.getValue().secureContext ? 0 : 1);

  // By the key's path, which is the defaulted one; Cookie.path() is null when Set-Cookie had no Path.
  private static final Comparator<Map.Entry<CookieKey, StoredCookie>> LONGER_PATH_FIRST =
          Comparator.<Map.Entry<CookieKey, StoredCookie>>comparingInt(entry -> entry.getKey().path.length())
                  .reversed();

  private void collectStoredCookies(String domain, String path, boolean tls, boolean secure, boolean isExactMatch,
                                    List<Map.Entry<CookieKey, StoredCookie>> out) {
    final Map<CookieKey, StoredCookie> innerMap = cookieJar.get(domain);
    if (innerMap == null) {
      return;
    }

    for (Map.Entry<CookieKey, StoredCookie> entry : innerMap.entrySet()) {
      CookieKey key = entry.getKey();
      StoredCookie storedCookie = entry.getValue();
      if (!hasCookieExpired(storedCookie.cookie, storedCookie.createdAt)
              && (isExactMatch || !storedCookie.hostOnly)
              && pathsMatch(key.path, path)
              && (tls || !storedCookie.cookie.isSecure() || (secure && !storedCookie.overTls))) {
        out.add(entry);
      }
    }
  }

  private void removeExpired() {
    final boolean[] removed = {false};
    cookieJar.values().forEach(cookieMap -> removed[0] |= cookieMap.entrySet().removeIf(
            v -> hasCookieExpired(v.getValue().cookie, v.getValue().createdAt)));
    if (removed[0]) {
      cookieJar.entrySet().removeIf(entry -> entry.getValue() == null || entry.getValue().isEmpty());
    }
  }

  private static class CookieKey implements Comparable<CookieKey> {
    final String name;
    final String path;

    CookieKey(String name, String path) {
      this.name = name;
      this.path = path;
    }

    @Override
    public int compareTo(CookieKey o) {
      Assertions.assertNotNull(o, "Parameter can't be null");
      int result;
      if ((result = this.name.compareTo(o.name)) == 0)
          result = this.path.compareTo(o.path);

      return result;
    }

    @Override
    public boolean equals(Object obj) {
      return obj instanceof CookieKey && this.compareTo((CookieKey) obj) == 0;
    }

    @Override
    public int hashCode() {
      int result = 17;
      result = 31 * result + name.hashCode();
      result = 31 * result + path.hashCode();
      return result;
    }

    @Override
    public String toString() {
      return String.format("%s: %s", name, path);
    }
  }

  private static class StoredCookie {
    final Cookie cookie;
    final boolean hostOnly;
    final boolean persistent;
    final long createdAt = System.currentTimeMillis();
    /** Received in a secure context, so it ranks first on a secure request. */
    final boolean secureContext;
    /** Arrived over TLS, so it is never sent in plaintext, loopback included. */
    final boolean overTls;

    StoredCookie(Cookie cookie, boolean hostOnly, boolean persistent, boolean secureContext, boolean overTls) {
      this.secureContext = secureContext;
      this.overTls = overTls;
      this.cookie = cookie;
      this.hostOnly = hostOnly;
      this.persistent = persistent;
    }

    @Override
    public String toString() {
      return String.format("%s; hostOnly %s; persistent %s", cookie.toString(), hostOnly, persistent);
    }
  }

  public static final class DomainUtils {
    private static final char DOT = '.';
      public static String getSubDomain(String domain) {
        if (domain == null || domain.isEmpty()) {
          return null;
        }
        final int indexOfDot = domain.indexOf(DOT);
        if (indexOfDot == -1) {
          return null;
        }
        return domain.substring(indexOfDot + 1);
      }

    private DomainUtils() {}
  }
}
