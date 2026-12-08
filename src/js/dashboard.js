
import { fetchJson } from './apiService.js';
import { getRecentCves } from './nvdApi.js';
import {
    normalizeNvdVulnerability,
    normalizeKevVulnerability,
} from './vulnerabilityNormalizer.js';

export async function loadDashboardData() {
    const [nvdData, kevData] = await Promise.all([
        getRecentCves(),
        fetchJson(
            `${import.meta.env.BASE_URL}data/known-exploited-vulnerabilities.json`
        ),
    ]);

    const recentVulnerabilities =
        nvdData.vulnerabilities.map(normalizeNvdVulnerability);

    const knownExploited =
        (kevData.vulnerabilities ?? [])
            .map(normalizeKevVulnerability)
            .sort((a, b) =>
                new Date(b.kevDetails.dateAdded) -
                new Date(a.kevDetails.dateAdded)
            );

    const severityCounts = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        unknown: 0,
    };

    recentVulnerabilities.forEach((item) => {
        const severity = item.severity.toLowerCase();

        if (Object.hasOwn(severityCounts, severity)) {
            severityCounts[severity]++;
        } else {
            severityCounts.unknown++;
        }
    });

    return {
        totalVulnerabilities: nvdData.totalResults,
        severityCounts,
        recentVulnerabilities,
        knownExploited,
        kevTotal: knownExploited.length,
        kevCatalogVersion: kevData.catalogVersion,
    };
}
