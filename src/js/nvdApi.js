
import { fetchJson } from './apiService.js';

const NVD_BASE_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

const CACHE_DURATION = 5 * 60 * 1000;
const REQUEST_TIMEOUT = 10000;

const RATE_LIMIT_WINDOW = 30 * 1000;
const MAX_REQUESTS = 4;

const requestTimestamps = [];

const cache = new Map();
const pendingRequests = new Map();

function checkRateLimit() {
    const now = Date.now();

    while (
        requestTimestamps.length > 0 &&
        now - requestTimestamps[0] >= RATE_LIMIT_WINDOW
    ) {
        requestTimestamps.shift();
    }

    if (requestTimestamps.length >= MAX_REQUESTS) {
        throw new Error(
            'Request limit reached. Please wait before searching again.'
        );
    }

    requestTimestamps.push(now);
}

export function searchCves(keyword) {
    const normalizedKeyword = keyword.trim();

    if (!normalizedKeyword) {
        return Promise.reject(
            new Error('Please enter a search keyword.')
        );
    }

    const isCveId = /^CVE-\d{4}-\d{4,}$/i.test(normalizedKeyword);

    const cacheKey = isCveId
        ? `cve:${normalizedKeyword.toLowerCase()}`
        : `keyword:${normalizedKeyword.toLowerCase()}`;
    const cachedResult = cache.get(cacheKey);

    if (cachedResult && Date.now() - cachedResult.timestamp < CACHE_DURATION) {
        return Promise.resolve(cachedResult.data);
    }

    if (pendingRequests.has(cacheKey)) {
        return pendingRequests.get(cacheKey);
    }

    const request = fetchCves(normalizedKeyword, cacheKey)
        .finally(() => {
            pendingRequests.delete(cacheKey);
        });

    pendingRequests.set(cacheKey, request);

    return request;
}

export function getRecentCves() {
    const cacheKey = '__recent_cves__';
    const cachedResult = cache.get(cacheKey);

    if (cachedResult && Date.now() - cachedResult.timestamp < CACHE_DURATION) {
        return Promise.resolve(cachedResult.data);
    }

    if (pendingRequests.has(cacheKey)) {
        return pendingRequests.get(cacheKey);
    }

    const request = fetchRecentCves(cacheKey)
        .finally(() => {
            pendingRequests.delete(cacheKey);
        });

    pendingRequests.set(cacheKey, request);

    return request;
}


async function fetchRecentCves(cacheKey) {
    checkRateLimit();

    const now = new Date();
    const thirtyDaysAgo = new Date(
        now.getTime() - 30 * 24 * 60 * 60 * 1000
    );

    const url = new URL(NVD_BASE_URL);

    url.searchParams.set('pubStartDate', thirtyDaysAgo.toISOString());
    url.searchParams.set('pubEndDate', now.toISOString());
    url.searchParams.set('resultsPerPage', '10');

    const data = await fetchJson(url, {
        timeout: REQUEST_TIMEOUT,
    });

    const vulnerabilities = (data.vulnerabilities ?? [])
        .sort((a, b) =>
            new Date(b.cve.published) - new Date(a.cve.published)
        );

    const result = {
        totalResults: data.totalResults ?? 0,
        vulnerabilities,
    };

    cache.set(cacheKey, {
        data: result,
        timestamp: Date.now(),
    });

    return result;
}



async function fetchCves(keyword, cacheKey) {
    checkRateLimit();

    const url = new URL(NVD_BASE_URL);

    const isCveId = /^CVE-\d{4}-\d{4,}$/i.test(keyword);

    if (isCveId) {
        url.searchParams.set('cveIds', keyword.toUpperCase());
    } else {
        url.searchParams.set('keywordSearch', keyword);
    }

    url.searchParams.set('resultsPerPage', '10');

    const data = await fetchJson(url, {
        timeout: REQUEST_TIMEOUT,
    });

    const result = {
        totalResults: data.totalResults ?? 0,
        vulnerabilities: data.vulnerabilities ?? [],
    };

    cache.set(cacheKey, {
        data: result,
        timestamp: Date.now(),
    });

    return result;
}

