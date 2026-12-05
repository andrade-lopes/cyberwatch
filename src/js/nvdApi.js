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

    // Remove timestamps older than 30 seconds.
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

    const cacheKey = normalizedKeyword.toLowerCase();
    const cachedResult = cache.get(cacheKey);

    // Reuse recent results.
    if (cachedResult && Date.now() - cachedResult.timestamp < CACHE_DURATION) {
        return Promise.resolve(cachedResult.data);
    }

    // Reuse an ongoing request for the same keyword.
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

async function fetchCves(keyword, cacheKey) {
    checkRateLimit();
    const url = new URL(NVD_BASE_URL);
    url.searchParams.set('keywordSearch', keyword);
    url.searchParams.set('resultsPerPage', '10');

    const controller = new AbortController();
    const timeoutId = setTimeout(
        () => controller.abort(),
        REQUEST_TIMEOUT
    );

    try {
        const response = await fetch(url, {
            signal: controller.signal,
        });

        if (response.status === 429) {
            throw new Error(
                'Too many requests. Please wait before trying again.'
            );
        }

        if (!response.ok) {
            throw new Error(`NVD API error: HTTP ${response.status}`);
        }

        const data = await response.json();

        const result = {
            totalResults: data.totalResults ?? 0,
            vulnerabilities: data.vulnerabilities ?? [],
        };

        cache.set(cacheKey, {
            data: result,
            timestamp: Date.now(),
        });

        return result;
    } catch (error) {
        if (error.name === 'AbortError') {
            throw new Error('The request timed out. Please try again.');
        }

        throw error;
    } finally {
        clearTimeout(timeoutId);
    }
}
