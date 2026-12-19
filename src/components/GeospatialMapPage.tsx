import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import L from 'leaflet';
import {
  APILoadingStatus,
  APIProvider,
  AdvancedMarker,
  Circle,
  InfoWindow,
  Map as GoogleMap,
  Pin,
  useAdvancedMarkerRef,
  useApiLoadingStatus,
  useMap,
  useMapsLibrary,
} from '@vis.gl/react-google-maps';
import {
  AlertTriangle,
  Check,
  Compass,
  Copy,
  Crosshair,
  ExternalLink,
  Layers,
  Loader2,
  MapPin,
  Search,
  Trash2,
} from 'lucide-react';
import { geocodeLocationQuery, reverseGeocodeCoords } from '../lib/osintApi';
import type { EvidenceItem, GeocodedLocationResult, GeospatialObservation } from '../types/osint';

interface GeospatialMapPageProps {
  observations: GeospatialObservation[];
  evidence: EvidenceItem[];
}

type GoogleMapStyleMode = 'roadmap' | 'hybrid' | 'satellite';

function formatDmsCoordinate(value: number, isLatitude: boolean): string {
  const abs = Math.abs(value);
  const degrees = Math.floor(abs);
  const minutesFloat = (abs - degrees) * 60;
  const minutes = Math.floor(minutesFloat);
  const seconds = ((minutesFloat - minutes) * 60).toFixed(1);
  const hemi = isLatitude ? (value >= 0 ? 'N' : 'S') : value >= 0 ? 'E' : 'W';
  return `${degrees}°${String(minutes).padStart(2, '0')}'${String(seconds).padStart(4, '0')}"${hemi}`;
}

function parseCoordinateInput(input: string): { latitude: number; longitude: number } | null {
  const match = input.trim().match(/^(-?\d+(?:\.\d+)?)\s*[,\s]\s*(-?\d+(?:\.\d+)?)$/);
  if (!match) return null;
  const lat = Number(match[1]);
  const lng = Number(match[2]);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
    return null;
  }
  return { latitude: lat, longitude: lng };
}

function extractLocationStringFromEvidence(rawExcerpt: string): string {
  const locationMatch = rawExcerpt.match(/Location:\s*([^|;\n]+)/i);
  if (locationMatch?.[1]) {
    return locationMatch[1].trim();
  }
  return rawExcerpt.replace(/^Location\s*[:-]?\s*/i, '').trim().slice(0, 120);
}

function getSafeGoogleMapsUrl(lat: number, lng: number): string | null {
  if (!Number.isFinite(lat) || !Number.isFinite(lng)) return null;
  return `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${lat},${lng}`)}`;
}

function getObservationColors(kind: GeospatialObservation['kind']) {
  if (kind === 'infrastructure_host') {
    return {
      hex: '#a855f7',
      border: '#d8b4fe',
      glyph: '#faf5ff',
      badge: 'Hosting Host',
    };
  }
  if (kind === 'geocoded_lookup') {
    return {
      hex: '#10b981',
      border: '#6ee7b7',
      glyph: '#ecfdf5',
      badge: 'Geocoded Lookup',
    };
  }
  return {
    hex: '#3b82f6',
    border: '#93c5fd',
    glyph: '#eff6ff',
    badge: 'IP Telemetry',
  };
}

function MapStatusMonitor({
  onStatusError,
  onPlacesReady,
}: {
  onStatusError: (message: string | null) => void;
  onPlacesReady: (placesLib: google.maps.PlacesLibrary | null) => void;
}) {
  const status = useApiLoadingStatus();
  const placesLib = useMapsLibrary('places');

  useEffect(() => {
    onPlacesReady(placesLib);
  }, [placesLib, onPlacesReady]);

  useEffect(() => {
    if (status === APILoadingStatus.AUTH_FAILURE) {
      onStatusError(
        'Google Maps JavaScript API authentication failed. Verify that Maps JavaScript API is enabled and referrer restrictions permit this host.'
      );
    } else if (status === APILoadingStatus.FAILED) {
      onStatusError('Unable to load Google Maps JavaScript SDK. Check network connectivity or browser blockers.');
    } else if (status === APILoadingStatus.LOADED) {
      onStatusError(null);
    }
  }, [status, onStatusError]);

  return null;
}

function haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function extractPlaceComponent(
  components: google.maps.places.AddressComponent[] | undefined,
  types: string[]
): string | null {
  if (!Array.isArray(components)) return null;
  for (const t of types) {
    const match = components.find((c) => Array.isArray(c.types) && c.types.includes(t));
    if (match?.longText) return match.longText;
  }
  return null;
}

function normalizePlaceToGeocodedResult(
  query: string,
  place: google.maps.places.Place,
  fallbackLat?: number,
  fallbackLng?: number
): GeocodedLocationResult {
  const lat = place.location?.lat() ?? fallbackLat;
  const lng = place.location?.lng() ?? fallbackLng;
  if (typeof lat !== 'number' || typeof lng !== 'number' || !Number.isFinite(lat) || !Number.isFinite(lng)) {
    throw new Error('Place result did not include coordinates.');
  }

  let uncertaintyKm = 2;
  let viewportPayload: GeocodedLocationResult['viewport'] = null;
  if (place.viewport) {
    const ne = place.viewport.getNorthEast();
    const sw = place.viewport.getSouthWest();
    const halfDiag = haversineKm(ne.lat(), ne.lng(), sw.lat(), sw.lng()) / 2;
    uncertaintyKm = Math.max(0.25, Math.min(2500, Math.round(halfDiag * 10) / 10));
    viewportPayload = {
      northeast: { lat: ne.lat(), lng: ne.lng() },
      southwest: { lat: sw.lat(), lng: sw.lng() },
    };
  }

  const comps = place.addressComponents;
  return {
    query,
    formattedAddress:
      place.formattedAddress || place.displayName || `${lat.toFixed(5)}, ${lng.toFixed(5)}`,
    latitude: lat,
    longitude: lng,
    placeId: place.id || null,
    locationType: place.displayName ? 'PLACES_API_NEW' : 'APPROXIMATE',
    uncertaintyKm,
    precisionLabel: `places bounds (~${uncertaintyKm} km)`,
    country: extractPlaceComponent(comps, ['country']),
    region: extractPlaceComponent(comps, ['administrative_area_level_1', 'administrative_area_level_2']),
    city: extractPlaceComponent(comps, ['locality', 'postal_town', 'sublocality']),
    postalCode: extractPlaceComponent(comps, ['postal_code']),
    types: Array.isArray(place.types) ? place.types.slice(0, 6) : [],
    viewport: viewportPayload,
    googleMapsUrl: `https://www.google.com/maps/search/?api=1&query=${lat},${lng}`,
    source: 'Google Maps Places API (New)',
    queriedAt: new Date().toISOString(),
  };
}

function MapViewportController({
  focusLat,
  focusLng,
  focusNonce,
  boundsSignature,
  points,
}: {
  focusLat: number | null;
  focusLng: number | null;
  focusNonce: number;
  boundsSignature: string;
  points: Array<{ lat: number; lng: number }>;
}) {
  const map = useMap();
  const pointsRef = useRef(points);
  pointsRef.current = points;

  useEffect(() => {
    if (!map) return;
    if (focusLat !== null && focusLng !== null && focusNonce > 0) {
      map.panTo({ lat: focusLat, lng: focusLng });
      const currentZoom = map.getZoom() ?? 2;
      if (currentZoom < 9) {
        map.setZoom(9);
      }
    }
  }, [map, focusLat, focusLng, focusNonce]);

  useEffect(() => {
    if (!map) return;
    const currentPoints = pointsRef.current;
    if (currentPoints.length === 0) {
      map.setCenter({ lat: 25, lng: 10 });
      map.setZoom(2);
      return;
    }
    if (currentPoints.length === 1) {
      map.setCenter(currentPoints[0]);
      map.setZoom(8);
      return;
    }
    if (typeof google !== 'undefined' && google.maps?.LatLngBounds) {
      const bounds = new google.maps.LatLngBounds();
      for (const pt of currentPoints) {
        bounds.extend(pt);
      }
      map.fitBounds(bounds, 56);
    }
  }, [map, boundsSignature]);

  return null;
}

function ObservationMarker({
  observation,
  isSelected,
  isInfoOpen,
  onSelect,
  onCloseInfo,
}: {
  observation: GeospatialObservation;
  isSelected: boolean;
  isInfoOpen: boolean;
  onSelect: (obs: GeospatialObservation) => void;
  onCloseInfo: () => void;
}) {
  const [markerRef, marker] = useAdvancedMarkerRef();
  const colors = getObservationColors(observation.kind);
  const locationSummary =
    [observation.city, observation.region, observation.country].filter(Boolean).join(', ') ||
    'Location details unavailable';

  return (
    <>
      <AdvancedMarker
        ref={markerRef}
        position={{ lat: observation.latitude, lng: observation.longitude }}
        title={observation.label}
        onClick={() => onSelect(observation)}
      >
        <Pin
          background={colors.hex}
          borderColor={isSelected ? '#ffffff' : colors.border}
          glyphColor={colors.glyph}
          scale={isSelected ? 1.25 : 1}
        />
      </AdvancedMarker>
      {isInfoOpen && marker && (
        <InfoWindow anchor={marker} onCloseClick={onCloseInfo} maxWidth={290}>
          <div className="text-xs text-slate-900 space-y-1.5 p-0.5">
            <div className="font-mono font-semibold text-slate-950">{observation.label}</div>
            <div className="text-slate-700 font-medium">{locationSummary}</div>
            <div className="font-mono text-[11px] text-slate-700">
              {observation.latitude.toFixed(5)}, {observation.longitude.toFixed(5)}
            </div>
            <div className="text-[11px] text-slate-600">
              Precision: {observation.precisionLabel} (±{observation.uncertaintyKm} km)
            </div>
            <div className="text-[11px] text-slate-500">Source: {observation.source}</div>
          </div>
        </InfoWindow>
      )}
    </>
  );
}

function LeafletFallbackMap({
  observations,
  selectedId,
  onSelect,
}: {
  observations: GeospatialObservation[];
  selectedId: string | null;
  onSelect: (obs: GeospatialObservation) => void;
}) {
  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const mapInstanceRef = useRef<L.Map | null>(null);
  const layerGroupRef = useRef<L.LayerGroup | null>(null);

  useEffect(() => {
    if (!mapContainerRef.current || mapInstanceRef.current) return;
    const map = L.map(mapContainerRef.current, {
      center: [25, 10],
      zoom: 2,
      minZoom: 2,
      maxZoom: 15,
      worldCopyJump: true,
    });
    L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
      attribution: '&copy; OpenStreetMap contributors &copy; CARTO',
      subdomains: 'abcd',
      maxZoom: 19,
    }).addTo(map);
    const group = L.layerGroup().addTo(map);
    mapInstanceRef.current = map;
    layerGroupRef.current = group;

    return () => {
      map.remove();
      mapInstanceRef.current = null;
      layerGroupRef.current = null;
    };
  }, []);

  useEffect(() => {
    const map = mapInstanceRef.current;
    const group = layerGroupRef.current;
    if (!map || !group) return;

    group.clearLayers();
    if (observations.length === 0) {
      map.setView([25, 10], 2);
      return;
    }

    const bounds: L.LatLngTuple[] = [];
    for (const obs of observations) {
      const coords: L.LatLngTuple = [obs.latitude, obs.longitude];
      bounds.push(coords);
      const isSelected = selectedId === obs.id;
      const color = getObservationColors(obs.kind).hex;

      L.circle(coords, {
        radius: Math.max(500, obs.uncertaintyKm * 1000),
        color,
        weight: isSelected ? 2 : 1,
        fillColor: color,
        fillOpacity: isSelected ? 0.22 : 0.12,
      }).addTo(group);

      const marker = L.circleMarker(coords, {
        radius: isSelected ? 8 : 6,
        color: '#f8fafc',
        weight: 1.5,
        fillColor: color,
        fillOpacity: 0.95,
      });

      const locText = [obs.city, obs.region, obs.country].filter(Boolean).join(', ') || 'Approximate Location';
      const popupEl = document.createElement('div');
      popupEl.className = 'text-xs space-y-1 max-w-[240px]';
      const titleEl = document.createElement('div');
      titleEl.className = 'font-mono font-semibold text-blue-300';
      titleEl.textContent = obs.label;
      const locEl = document.createElement('div');
      locEl.textContent = locText;
      const radiusEl = document.createElement('div');
      radiusEl.className = 'font-mono text-slate-400';
      radiusEl.textContent = `Precision: ${obs.precisionLabel} (±${obs.uncertaintyKm} km)`;
      popupEl.append(titleEl, locEl, radiusEl);
      marker.bindPopup(popupEl);
      marker.on('click', () => onSelect(obs));
      marker.addTo(group);
    }

    if (bounds.length === 1) {
      map.setView(bounds[0], 8);
    } else if (bounds.length > 1) {
      map.fitBounds(bounds, { padding: [45, 45], maxZoom: 8 });
    }
  }, [observations, selectedId, onSelect]);

  return <div ref={mapContainerRef} className="w-full h-[500px] z-0" />;
}

export function GeospatialMapPage({ observations, evidence }: GeospatialMapPageProps) {
  const googleMapsApiKey = (import.meta.env.VITE_GOOGLE_MAPS_API_KEY || '').trim();

  const [customLookups, setCustomLookups] = useState<GeospatialObservation[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [infoOpenId, setInfoOpenId] = useState<string | null>(null);
  const [focusCoords, setFocusCoords] = useState<{ lat: number | null; lng: number | null; nonce: number }>({
    lat: null,
    lng: null,
    nonce: 0,
  });

  const [lookupInput, setLookupInput] = useState('');
  const [isGeocoding, setIsGeocoding] = useState(false);
  const [geoError, setGeoError] = useState<string | null>(null);
  const [mapsRuntimeError, setMapsRuntimeError] = useState<string | null>(null);
  const [useFallbackTiles, setUseFallbackTiles] = useState(false);
  const [mapTypeId, setMapTypeId] = useState<GoogleMapStyleMode>('roadmap');
  const [clickedLatLng, setClickedLatLng] = useState<{ lat: number; lng: number } | null>(null);
  const [reverseResult, setReverseResult] = useState<GeocodedLocationResult | null>(null);
  const [isReverseLoading, setIsReverseLoading] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const placesLibRef = useRef<google.maps.PlacesLibrary | null>(null);

  const handlePlacesReady = useCallback((lib: google.maps.PlacesLibrary | null) => {
    placesLibRef.current = lib;
  }, []);

  useEffect(() => {
    const handleAuthFailure = () => {
      setMapsRuntimeError(
        'Google Maps JavaScript API could not authenticate with the active key. You can switch to fallback map tiles below.'
      );
    };
    window.addEventListener('gmp-auth-failure', handleAuthFailure);
    return () => window.removeEventListener('gmp-auth-failure', handleAuthFailure);
  }, []);

  const combinedObservations = useMemo(
    () => [...customLookups, ...observations],
    [customLookups, observations]
  );

  const selectedObservation = useMemo(
    () => combinedObservations.find((item) => item.id === selectedId) || null,
    [combinedObservations, selectedId]
  );

  const selfReportedLocations = useMemo(
    () =>
      evidence.filter(
        (ev) => ev.indicatorType === 'profile' && /location/i.test(ev.rawExcerpt)
      ),
    [evidence]
  );

  const boundsSignature = useMemo(
    () =>
      combinedObservations
        .map((obs) => `${obs.id}:${obs.latitude.toFixed(4)},${obs.longitude.toFixed(4)}`)
        .join('|'),
    [combinedObservations]
  );

  const mapPoints = useMemo(
    () => combinedObservations.map((obs) => ({ lat: obs.latitude, lng: obs.longitude })),
    [combinedObservations]
  );

  const handleSelectObservation = useCallback((obs: GeospatialObservation) => {
    setSelectedId(obs.id);
    setInfoOpenId(obs.id);
    setFocusCoords((prev) => ({ lat: obs.latitude, lng: obs.longitude, nonce: prev.nonce + 1 }));
  }, []);

  const handleCopyCoords = useCallback(async (id: string, lat: number, lng: number) => {
    try {
      await navigator.clipboard.writeText(`${lat.toFixed(6)}, ${lng.toFixed(6)}`);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1600);
    } catch {
      // clipboard blocked in restricted frame
    }
  }, []);

  const addGeocodedObservation = useCallback((geo: GeocodedLocationResult, labelPrefix?: string) => {
    const obsId = `geo_lookup_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    const newObs: GeospatialObservation = {
      id: obsId,
      label: labelPrefix ? `${labelPrefix}: ${geo.query}` : geo.formattedAddress,
      kind: 'geocoded_lookup',
      latitude: geo.latitude,
      longitude: geo.longitude,
      uncertaintyKm: geo.uncertaintyKm,
      precisionLabel: geo.precisionLabel,
      country: geo.country,
      region: geo.region,
      city: geo.city,
      asnOrContext: geo.placeId ? `Place ID: ${geo.placeId}` : geo.locationType,
      source: geo.source,
      collectedAt: geo.queriedAt,
      disclaimer: `Google Maps Geocoding (${geo.locationType}) · ±${geo.uncertaintyKm} km precision bound.`,
    };
    setCustomLookups((prev) => [newObs, ...prev.slice(0, 14)]);
    setSelectedId(obsId);
    setInfoOpenId(obsId);
    setReverseResult(geo);
    setFocusCoords((prev) => ({ lat: geo.latitude, lng: geo.longitude, nonce: prev.nonce + 1 }));
  }, []);

  const resolveForwardLocation = useCallback(async (queryText: string): Promise<GeocodedLocationResult> => {
    const placesLib = placesLibRef.current;
    if (placesLib?.Place?.searchByText) {
      try {
        const { places } = await placesLib.Place.searchByText({
          textQuery: queryText,
          fields: ['displayName', 'formattedAddress', 'location', 'viewport', 'id', 'addressComponents'],
          maxResultCount: 1,
        });
        const match = places?.[0];
        if (!match) {
          throw new Error('No geographic location or place matched that query.');
        }
        return normalizePlaceToGeocodedResult(queryText, match);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/RESOURCE_EXHAUSTED|429|OVER_QUERY_LIMIT/i.test(msg)) {
          window.dispatchEvent(new CustomEvent('gmp-quota-exceeded'));
        }
        if (/not enabled|denied|ApiTargetBlocked|REQUEST_DENIED/i.test(msg)) {
          return geocodeLocationQuery(queryText);
        }
        throw err instanceof Error ? err : new Error(msg);
      }
    }
    return geocodeLocationQuery(queryText);
  }, []);

  const resolveReverseLocation = useCallback(
    async (lat: number, lng: number): Promise<GeocodedLocationResult> => {
      const placesLib = placesLibRef.current;
      if (placesLib?.Place?.searchNearby) {
        try {
          for (const radius of [1500, 15000]) {
            const { places } = await placesLib.Place.searchNearby({
              locationRestriction: { center: { lat, lng }, radius },
              fields: ['displayName', 'formattedAddress', 'location', 'viewport', 'id', 'addressComponents'],
              maxResultCount: 1,
            });
            const match = places?.[0];
            if (match) {
              return normalizePlaceToGeocodedResult(`${lat.toFixed(5)}, ${lng.toFixed(5)}`, match, lat, lng);
            }
          }
          throw new Error('No nearby indexed place found within 15 km of these coordinates.');
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (/RESOURCE_EXHAUSTED|429|OVER_QUERY_LIMIT/i.test(msg)) {
            window.dispatchEvent(new CustomEvent('gmp-quota-exceeded'));
          }
          if (/not enabled|denied|ApiTargetBlocked|REQUEST_DENIED/i.test(msg)) {
            return reverseGeocodeCoords(lat, lng);
          }
          throw err instanceof Error ? err : new Error(msg);
        }
      }
      return reverseGeocodeCoords(lat, lng);
    },
    []
  );

  const handleRunLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = lookupInput.trim();
    if (!trimmed) return;
    setGeoError(null);
    setIsGeocoding(true);
    try {
      const parsedPair = parseCoordinateInput(trimmed);
      if (parsedPair) {
        const directId = `geo_coord_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
        const directObs: GeospatialObservation = {
          id: directId,
          label: `Coordinates (${parsedPair.latitude.toFixed(4)}, ${parsedPair.longitude.toFixed(4)})`,
          kind: 'geocoded_lookup',
          latitude: parsedPair.latitude,
          longitude: parsedPair.longitude,
          uncertaintyKm: 0.25,
          precisionLabel: 'explicit coordinates',
          country: null,
          region: null,
          city: null,
          asnOrContext: 'Manual coordinate input',
          source: 'Direct Coordinate Plot',
          collectedAt: new Date().toISOString(),
          disclaimer: 'Exact user-entered coordinates.',
        };
        setCustomLookups((prev) => [directObs, ...prev.slice(0, 14)]);
        setSelectedId(directId);
        setInfoOpenId(directId);
        setFocusCoords((prev) => ({
          lat: parsedPair.latitude,
          lng: parsedPair.longitude,
          nonce: prev.nonce + 1,
        }));

        try {
          const res = await resolveReverseLocation(parsedPair.latitude, parsedPair.longitude);
          setReverseResult(res);
          setCustomLookups((prev) =>
            prev.map((item) =>
              item.id === directId
                ? {
                    ...item,
                    label: res.formattedAddress,
                    uncertaintyKm: res.uncertaintyKm,
                    precisionLabel: res.precisionLabel,
                    country: res.country,
                    region: res.region,
                    city: res.city,
                    asnOrContext: res.placeId ? `Place ID: ${res.placeId}` : res.locationType,
                    source: res.source,
                    disclaimer: `Google Maps location match · ±${res.uncertaintyKm} km precision bound.`,
                  }
                : item
            )
          );
        } catch (revErr) {
          setGeoError(
            revErr instanceof Error
              ? `Coordinate pinned on map; nearby place context unavailable: ${revErr.message}`
              : 'Coordinate pinned on map; nearby place context unavailable.'
          );
        }
      } else {
        const res = await resolveForwardLocation(trimmed);
        addGeocodedObservation(res);
      }
    } catch (err) {
      setGeoError(err instanceof Error ? err.message : 'Unable to resolve location or coordinates.');
    } finally {
      setIsGeocoding(false);
    }
  };

  const handleReverseGeocodePoint = async (lat: number, lng: number) => {
    setGeoError(null);
    setIsReverseLoading(true);
    try {
      const res = await resolveReverseLocation(lat, lng);
      setReverseResult(res);
    } catch (err) {
      setGeoError(err instanceof Error ? err.message : 'Unable to resolve location context for coordinates.');
    } finally {
      setIsReverseLoading(false);
    }
  };

  const handleGeocodeProfileExcerpt = async (rawExcerpt: string, indicator: string) => {
    const query = extractLocationStringFromEvidence(rawExcerpt);
    if (!query) return;
    setLookupInput(query);
    setGeoError(null);
    setIsGeocoding(true);
    try {
      const res = await resolveForwardLocation(query);
      addGeocodedObservation(res, indicator);
    } catch (err) {
      setGeoError(err instanceof Error ? err.message : 'Unable to locate self-reported location.');
    } finally {
      setIsGeocoding(false);
    }
  };

  const showGoogleMap = Boolean(googleMapsApiKey) && !useFallbackTiles;

  return (
    <div className="space-y-6">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-semibold text-slate-100">Geospatial Intelligence & Coordinate Map</h1>
            <p className="text-xs text-slate-400 mt-1">
              Interactive Google Maps Platform view for IP infrastructure hubs, host coordinates, and address or reverse-coordinate lookups.
            </p>
          </div>
          <div className="flex items-center gap-3">
            <span className="font-mono text-xs tabular-nums text-slate-300">
              {combinedObservations.length} plotted location(s)
            </span>
            {showGoogleMap && (
              <div className="inline-flex items-center rounded-lg border border-[#243254] bg-[#060913] p-0.5 text-[11px]">
                {(['roadmap', 'hybrid', 'satellite'] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setMapTypeId(mode)}
                    className={`px-2.5 py-1 rounded capitalize transition-colors ${
                      mapTypeId === mode
                        ? 'bg-blue-600 text-white'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {mode}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        <form onSubmit={handleRunLookup} className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={lookupInput}
              onChange={(e) => setLookupInput(e.target.value)}
              placeholder="Find location or coordinates (e.g. 'Ashburn, VA' or '37.4220, -122.0841')"
              className="w-full bg-[#060913] border border-[#243254] focus:border-blue-500 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={isGeocoding || !lookupInput.trim()}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white transition-colors whitespace-nowrap"
          >
            {isGeocoding ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                Resolving...
              </>
            ) : (
              <>
                <Crosshair className="w-3.5 h-3.5" />
                Locate on Map
              </>
            )}
          </button>
        </form>

        {geoError && (
          <div className="bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-2.5 text-xs text-red-200 flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <span>{geoError}</span>
          </div>
        )}

        {mapsRuntimeError && (
          <div className="bg-amber-950/30 border border-amber-500/40 rounded-lg px-4 py-2.5 text-xs text-amber-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>{mapsRuntimeError}</span>
            </div>
            <button
              type="button"
              onClick={() => setUseFallbackTiles((prev) => !prev)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-amber-400/40 hover:bg-amber-950/50 text-amber-100 whitespace-nowrap self-start"
            >
              <Layers className="w-3.5 h-3.5" />
              {useFallbackTiles ? 'Retry Google Maps' : 'Switch to Fallback Tiles'}
            </button>
          </div>
        )}

        <div className="bg-amber-950/25 border border-amber-500/35 rounded-lg px-4 py-3 flex items-start gap-3 text-xs text-amber-200 leading-relaxed">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold text-amber-100">Geolocation Accuracy Disclaimer:</span> Public IP
            geolocation reflects regional ISP routing hubs, cloud PoPs, or CDN edges rather than physical street
            addresses. Uncertainty circles reflect estimated confidence bounds (±25 km city, ±150 km region, ±500 km
            country, or Geocoding API viewport bounds).
          </div>
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <section className="xl:col-span-8 space-y-4">
          <div className="bg-[#0E1528] border border-[#1E2945] rounded-xl overflow-hidden">
            {showGoogleMap ? (
              <div className="w-full h-[500px]">
                <APIProvider
                  apiKey={googleMapsApiKey}
                  libraries={['marker', 'places']}
                  onError={(err) => {
                    console.error('Google Maps APIProvider error:', err);
                    setMapsRuntimeError('Unable to initialize Google Maps Platform SDK. Please check your API key and enabled APIs.');
                  }}
                >
                  <MapStatusMonitor onStatusError={setMapsRuntimeError} onPlacesReady={handlePlacesReady} />
                  <GoogleMap
                    style={{ width: '100%', height: '100%', position: 'relative' }}
                    mapId="DEMO_MAP_ID"
                    colorScheme="DARK"
                    mapTypeId={mapTypeId}
                    defaultCenter={{ lat: 25, lng: 10 }}
                    defaultZoom={2}
                    gestureHandling="greedy"
                    streetViewControl={false}
                    fullscreenControl={true}
                    internalUsageAttributionIds={['gmp_mcp_codeassist_v1_aistudio']}
                    onClick={(ev) => {
                      if (ev.detail.latLng) {
                        setClickedLatLng({ lat: ev.detail.latLng.lat, lng: ev.detail.latLng.lng });
                      }
                    }}
                  >
                    <MapViewportController
                      focusLat={focusCoords.lat}
                      focusLng={focusCoords.lng}
                      focusNonce={focusCoords.nonce}
                      boundsSignature={boundsSignature}
                      points={mapPoints}
                    />
                    {combinedObservations.map((obs) => {
                      const colors = getObservationColors(obs.kind);
                      const isSelected = selectedId === obs.id;
                      return (
                        <React.Fragment key={obs.id}>
                          <Circle
                            center={{ lat: obs.latitude, lng: obs.longitude }}
                            radius={Math.max(250, obs.uncertaintyKm * 1000)}
                            strokeColor={colors.hex}
                            strokeWeight={isSelected ? 2 : 1}
                            fillColor={colors.hex}
                            fillOpacity={isSelected ? 0.22 : 0.11}
                            clickable={false}
                          />
                          <ObservationMarker
                            observation={obs}
                            isSelected={isSelected}
                            isInfoOpen={infoOpenId === obs.id}
                            onSelect={handleSelectObservation}
                            onCloseInfo={() => setInfoOpenId(null)}
                          />
                        </React.Fragment>
                      );
                    })}
                    {clickedLatLng && (
                      <AdvancedMarker position={clickedLatLng} title="Inspected Coordinate">
                        <Pin background="#f59e0b" borderColor="#fde68a" glyphColor="#451a03" scale={0.9} />
                      </AdvancedMarker>
                    )}
                  </GoogleMap>
                </APIProvider>
              </div>
            ) : (
              <LeafletFallbackMap
                observations={combinedObservations}
                selectedId={selectedId}
                onSelect={handleSelectObservation}
              />
            )}
          </div>

          {(selectedObservation || clickedLatLng || reverseResult) && (
            <div className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-[#1E2945] pb-3">
                <div className="flex items-center gap-2">
                  <Crosshair className="w-4 h-4 text-emerald-400" />
                  <h2 className="text-sm font-semibold text-slate-100">Important Coordinates Inspector</h2>
                </div>
                <span className="text-[11px] font-mono text-slate-400">
                  Click anywhere on the map or select an infrastructure node
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                {(selectedObservation || clickedLatLng) && (() => {
                  const activeLat = selectedObservation ? selectedObservation.latitude : clickedLatLng!.lat;
                  const activeLng = selectedObservation ? selectedObservation.longitude : clickedLatLng!.lng;
                  const activeTitle = selectedObservation ? selectedObservation.label : 'Map Pinpoint Selection';
                  const mapsExternalUrl = getSafeGoogleMapsUrl(activeLat, activeLng);

                  return (
                    <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-4 space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-blue-300 truncate">{activeTitle}</span>
                        {selectedObservation && (
                          <span className="font-mono text-[11px] text-slate-400 tabular-nums shrink-0">
                            ±{selectedObservation.uncertaintyKm} km
                          </span>
                        )}
                      </div>
                      <div className="space-y-1 font-mono text-[11px]">
                        <div className="text-slate-200 tabular-nums">
                          DD: {activeLat.toFixed(6)}, {activeLng.toFixed(6)}
                        </div>
                        <div className="text-slate-400 tabular-nums">
                          DMS: {formatDmsCoordinate(activeLat, true)} {formatDmsCoordinate(activeLng, false)}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => handleCopyCoords('inspector', activeLat, activeLng)}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-[#243254] hover:border-slate-500 text-slate-200 transition-colors"
                        >
                          {copiedId === 'inspector' ? (
                            <>
                              <Check className="w-3.5 h-3.5 text-emerald-400" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="w-3.5 h-3.5" />
                              Copy Coordinates
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          disabled={isReverseLoading}
                          onClick={() => handleReverseGeocodePoint(activeLat, activeLng)}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-blue-600/20 border border-blue-500/40 hover:bg-blue-600/30 text-blue-200 transition-colors disabled:opacity-50"
                        >
                          {isReverseLoading ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          ) : (
                            <Search className="w-3.5 h-3.5" />
                          )}
                          Reverse Geocode
                        </button>
                        {mapsExternalUrl && (
                          <a
                            href={mapsExternalUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-slate-300 hover:text-blue-300 px-2 py-1"
                          >
                            Google Maps
                            <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                      </div>
                    </div>
                  );
                })()}

                {reverseResult && (
                  <div className="bg-[#060913] border border-emerald-500/30 rounded-lg p-4 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-emerald-300">Resolved Google Geocoding Match</span>
                      <span className="font-mono text-[11px] text-slate-400">{reverseResult.locationType}</span>
                    </div>
                    <div className="text-slate-200 leading-relaxed">{reverseResult.formattedAddress}</div>
                    <div className="font-mono text-[11px] text-slate-400 tabular-nums space-y-0.5">
                      <div>
                        Coordinates: {reverseResult.latitude.toFixed(6)}, {reverseResult.longitude.toFixed(6)} (±
                        {reverseResult.uncertaintyKm} km)
                      </div>
                      {reverseResult.placeId && <div className="truncate">Place ID: {reverseResult.placeId}</div>}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </section>

        <section className="xl:col-span-4 bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4 self-start">
          <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
            <div className="flex items-center gap-2">
              <Compass className="w-4 h-4 text-blue-400" />
              <h2 className="text-sm font-semibold text-slate-100">Observed Coordinates</h2>
            </div>
            <div className="flex items-center gap-2">
              {customLookups.length > 0 && (
                <button
                  type="button"
                  onClick={() => setCustomLookups([])}
                  title="Clear manual geocoded pins"
                  className="text-[11px] text-slate-400 hover:text-red-300 inline-flex items-center gap-1"
                >
                  <Trash2 className="w-3 h-3" />
                  Clear Lookups
                </button>
              )}
              <span className="font-mono text-xs text-slate-400 tabular-nums">
                {combinedObservations.length}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap gap-3 text-[11px] text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-blue-500" /> IP Geolocation
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-purple-500" /> Domain Host
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" /> Geocoded Query
            </span>
          </div>

          {combinedObservations.length === 0 ? (
            <div className="text-xs text-slate-400 bg-[#060913] border border-[#1E2945] rounded-lg p-5 text-center space-y-2">
              <MapPin className="w-6 h-6 text-slate-500 mx-auto" />
              <div>
                No IP or Domain hosting coordinates observed yet. Run an IP Intelligence or Domain lookup, or use the
                location search bar above to inspect coordinates.
              </div>
            </div>
          ) : (
            <div className="space-y-2.5 max-h-[440px] overflow-y-auto">
              {combinedObservations.map((obs) => {
                const colors = getObservationColors(obs.kind);
                return (
                  <button
                    key={obs.id}
                    type="button"
                    onClick={() => handleSelectObservation(obs)}
                    className={`w-full text-left p-3 rounded-lg border transition-colors space-y-1 text-xs ${
                      selectedId === obs.id
                        ? 'bg-[#131C33] border-blue-500/50'
                        : 'bg-[#060913] border-[#1E2945] hover:border-slate-600'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 font-mono">
                      <span className="font-semibold truncate" style={{ color: colors.hex }}>
                        {obs.label}
                      </span>
                      <span className="text-[11px] text-slate-400 tabular-nums shrink-0">
                        ±{obs.uncertaintyKm} km
                      </span>
                    </div>
                    <div className="text-slate-200">
                      {[obs.city, obs.region, obs.country].filter(Boolean).join(', ') || 'Location undisclosed'}
                    </div>
                    {obs.asnOrContext && (
                      <div className="text-[11px] font-mono text-slate-400 truncate">{obs.asnOrContext}</div>
                    )}
                    <div className="text-[11px] font-mono text-slate-500 tabular-nums">
                      {obs.latitude.toFixed(5)}, {obs.longitude.toFixed(5)} · {obs.source}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {selfReportedLocations.length > 0 && (
        <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-100">
            Non-Geocoded Self-Reported Public Profile Locations
          </h2>
          <p className="text-xs text-slate-400">
            Free-text location strings published on public user profiles are never geocoded automatically onto the
            infrastructure map because self-reported strings may be fictional, outdated, or ambiguous. Use explicit
            manual geocoding only when corroborating leads.
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            {selfReportedLocations.slice(0, 8).map((ev) => (
              <div
                key={ev.id}
                className="bg-[#060913] border border-[#1E2945] rounded-lg p-3 flex items-start justify-between gap-3"
              >
                <div className="space-y-1 min-w-0">
                  <div className="font-mono text-purple-300 truncate">{ev.indicator}</div>
                  <div className="text-slate-300 break-words">{ev.rawExcerpt}</div>
                </div>
                <button
                  type="button"
                  disabled={isGeocoding}
                  onClick={() => handleGeocodeProfileExcerpt(ev.rawExcerpt, ev.indicator)}
                  className="shrink-0 inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#243254] hover:border-emerald-500/60 text-emerald-300 text-[11px] transition-colors disabled:opacity-50"
                >
                  <MapPin className="w-3 h-3" />
                  Geocode
                </button>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
