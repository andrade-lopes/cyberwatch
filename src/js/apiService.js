
const DEFAULT_TIMEOUT = 10000;

export async function fetchJson(url, options = {}) {
    const {
        timeout = DEFAULT_TIMEOUT,
        ...fetchOptions
    } = options;

    const controller = new AbortController();

    const timeoutId = setTimeout(
        () => controller.abort(),
        timeout
    );

    try {
        const response = await fetch(url, {
            ...fetchOptions,
            signal: controller.signal,
        });

        if (response.status === 429) {
            throw new Error(
                'Too many requests. Please wait before trying again.'
            );
        }

        if (!response.ok) {
            throw new Error(
                `API request failed: HTTP ${response.status}`
            );
        }

        try {
            return await response.json();
        } catch {
            throw new Error(
                'The API returned an invalid JSON response.'
            );
        }
    } catch (error) {
        if (error.name === 'AbortError') {
            throw new Error(
                'The request timed out. Please try again.'
            );
        }

        if (error instanceof TypeError) {
            throw new Error(
                'Network error. Please check your internet connection.'
            );
        }

        throw error;
    } finally {
        clearTimeout(timeoutId);
    }
}
