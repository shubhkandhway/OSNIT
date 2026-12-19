import type { GeocodedLocationResult } from '../../src/types/osint.ts';
import { fetchWithTimeout } from '../utils/validation.ts';
import { recordSourceExecution } from './sourceRegistry.ts';

interface GoogleGeocodeAddressComponent {
  long_name: string;
  short_name: string;
  types: string[];
}

interface GoogleGeocodeViewport {
  northeast?: { lat: number; lng: number };
  southwest?: { lat: number; lng: number };
}

interface GoogleGeocodeResultItem {
  formatted_address?: string;
  place_id?: string;
  types?: string[];
  address_components?: GoogleGeocodeAddressComponent[];
  geometry?: {
    location?: { lat: number; lng: number };
    location_type?: string;
    viewport?: GoogleGeocodeViewport;
  };
}

interface GoogleGeocodeApiResponse {
  status: string;
  error_message?: string;
  results?: GoogleGeocodeResultItem[];
}

function getServerMapsApiKey(): string {
  const key = process.env.GOOGLE_MAPS_API_KEY?.trim() || '';
  if (!key) {
    throw new Error('Server-side Google Geocoding API key (GOOGLE_MAPS_API_KEY) is not configured.');
  }
  return key;
}

function haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return R * c;
}

function computePrecisionMetrics(
  locationType: string,
  viewport?: GoogleGeocodeViewport
): { uncertaintyKm: number; precisionLabel: string } {
  if (locationType === 'ROOFTOP') {
    return { uncertaintyKm: 0.1, precisionLabel: 'rooftop (~100m)' };
  }
  if (locationType === 'RANGE_INTERPOLATED') {
    return { uncertaintyKm: 0.5, precisionLabel: 'street interpolation (~500m)' };
  }
  if (
    viewport?.northeast &&
    viewport?.southwest &&
    typeof viewport.northeast.lat === 'number' &&
    typeof viewport.southwest.lat === 'number'
  ) {
    const halfDiag =
      haversineKm(
        viewport.northeast.lat,
        viewport.northeast.lng,
        viewport.southwest.lat,
        viewport.southwest.lng
      ) / 2;
    const rounded = Math.max(0.25, Math.min(2500, Math.round(halfDiag * 10) / 10));
    return {
      uncertaintyKm: rounded,
      precisionLabel:
        locationType === 'GEOMETRIC_CENTER'
          ? `geometric center (~${rounded} km bounds)`
          : `approximate region (~${rounded} km bounds)`,
    };
  }
  if (locationType === 'GEOMETRIC_CENTER') {
    return { uncertaintyKm: 2, precisionLabel: 'geometric center (~2 km)' };
  }
  return { uncertaintyKm: 15, precisionLabel: 'approximate (~15 km)' };
}

function extractAddressComponent(
  components: GoogleGeocodeAddressComponent[] | undefined,
  candidateTypes: string[]
): string | null {
  if (!Array.isArray(components)) return null;
  for (const type of candidateTypes) {
    const match = components.find((c) => Array.isArray(c.types) && c.types.includes(type));
    if (match?.long_name) return match.long_name;
  }
  return null;
}

function normalizeGoogleResult(
  query: string,
  item: GoogleGeocodeResultItem
): GeocodedLocationResult {
  const lat = item.geometry?.location?.lat;
  const lng = item.geometry?.location?.lng;
  if (typeof lat !== 'number' || typeof lng !== 'number') {
    throw new Error('Google Geocoding API response omitted coordinate geometry.');
  }

  const locationType = item.geometry?.location_type || 'APPROXIMATE';
  const viewport =
    item.geometry?.viewport?.northeast && item.geometry?.viewport?.southwest
      ? {
          northeast: item.geometry.viewport.northeast,
          southwest: item.geometry.viewport.southwest,
        }
      : null;

  const { uncertaintyKm, precisionLabel } = computePrecisionMetrics(locationType, item.geometry?.viewport);
  const components = item.address_components;

  return {
    query,
    formattedAddress: item.formatted_address || `${lat.toFixed(5)}, ${lng.toFixed(5)}`,
    latitude: lat,
    longitude: lng,
    placeId: item.place_id || null,
    locationType,
    uncertaintyKm,
    precisionLabel,
    country: extractAddressComponent(components, ['country']),
    region: extractAddressComponent(components, ['administrative_area_level_1', 'administrative_area_level_2']),
    city: extractAddressComponent(components, ['locality', 'postal_town', 'sublocality']),
    postalCode: extractAddressComponent(components, ['postal_code']),
    types: Array.isArray(item.types) ? item.types.slice(0, 8) : [],
    viewport,
    googleMapsUrl: `https://www.google.com/maps/search/?api=1&query=${lat},${lng}`,
    source: 'Google Maps Platform Geocoding API',
    queriedAt: new Date().toISOString(),
  };
}

async function callGoogleGeocodingEndpoint(
  queryLabel: string,
  searchParams: Record<string, string>
): Promise<GeocodedLocationResult> {
  const apiKey = getServerMapsApiKey();
  const url = new URL('https://maps.googleapis.com/maps/api/geocode/json');
  for (const [k, v] of Object.entries(searchParams)) {
    url.searchParams.set(k, v);
  }
  url.searchParams.set('key', apiKey);

  const response = await fetchWithTimeout(
    url.toString(),
    {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'X-Goog-Maps-Solution-ID': 'gmp_mcp_codeassist_v1_aistudio',
      },
    },
    7500
  );

  const latencyMs = response.latencyMs;

  if (response.status === 0) {
    recordSourceExecution('google_geocoding', false, latencyMs, response.error || 'Network timeout');
    throw new Error(response.error || 'Google Geocoding request failed or timed out.');
  }

  if (response.status === 429) {
    recordSourceExecution('google_geocoding', false, latencyMs, 'HTTP 429 rate/quota limit reached');
    throw new Error('Geocoding quota or rate limit reached. Please try again later.');
  }

  let payload: GoogleGeocodeApiResponse;
  try {
    payload = JSON.parse(response.text) as GoogleGeocodeApiResponse;
  } catch {
    recordSourceExecution('google_geocoding', false, latencyMs, `Non-JSON HTTP ${response.status}`);
    throw new Error(`Google Geocoding API returned an unexpected response (HTTP ${response.status}).`);
  }

    if (payload.status === 'OVER_QUERY_LIMIT' || payload.status === 'OVER_DAILY_LIMIT') {
      recordSourceExecution(
        'google_geocoding',
        false,
        latencyMs,
        payload.error_message || payload.status
      );
      throw new Error(
        payload.error_message || 'Unable to complete geocoding request due to API quota limits.'
      );
    }

    if (payload.status === 'REQUEST_DENIED') {
      recordSourceExecution(
        'google_geocoding',
        false,
        latencyMs,
        payload.error_message || 'REQUEST_DENIED'
      );
      throw new Error(
        payload.error_message ||
          'Google Geocoding request was denied. Verify that the Geocoding API is enabled and key restrictions permit server requests.'
      );
    }

    if (payload.status === 'ZERO_RESULTS' || !payload.results || payload.results.length === 0) {
      recordSourceExecution('google_geocoding', true, latencyMs);
      throw new Error('No geographic location or coordinates matched that query.');
    }

    if (payload.status !== 'OK') {
      recordSourceExecution('google_geocoding', false, latencyMs, payload.error_message || payload.status);
      throw new Error(payload.error_message || `Geocoding failed with status ${payload.status}.`);
    }

  recordSourceExecution('google_geocoding', true, latencyMs);
  return normalizeGoogleResult(queryLabel, payload.results[0]);
}

export async function geocodeAddressQuery(query: string): Promise<GeocodedLocationResult> {
  const cleaned = query.trim();
  if (!cleaned) {
    throw new Error('Provide an address, city, region, or place query to geocode.');
  }
  return callGoogleGeocodingEndpoint(cleaned, { address: cleaned });
}

export async function reverseGeocodeCoordinates(
  latitude: number,
  longitude: number
): Promise<GeocodedLocationResult> {
  if (
    !Number.isFinite(latitude) ||
    !Number.isFinite(longitude) ||
    latitude < -90 ||
    latitude > 90 ||
    longitude < -180 ||
    longitude > 180
  ) {
    throw new Error('Latitude must be between -90 and 90 and longitude between -180 and 180.');
  }
  const latlng = `${latitude.toFixed(6)},${longitude.toFixed(6)}`;
  return callGoogleGeocodingEndpoint(latlng, { latlng });
}
