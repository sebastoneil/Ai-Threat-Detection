import React, { useState, useEffect } from 'react';
import { MapContainer, TileLayer, Marker, Popup, Polyline, useMap } from 'react-leaflet';
import L from 'leaflet';
import { MapPin, Navigation, Server, ShieldAlert, Clock, Radio } from 'lucide-react';

// Custom SVG Icons for Leaflet Markers
const createCyberMarker = (color, text, isOrigin = false) => {
  return L.divIcon({
    className: 'custom-cyber-marker',
    html: `
      <div style="
        position: relative;
        width: 32px;
        height: 32px;
        display: flex;
        align-items: center;
        justify-content: center;
      ">
        ${isOrigin ? `
          <div style="
            position: absolute;
            width: 44px;
            height: 44px;
            border-radius: 50%;
            background: ${color}33;
            border: 1px solid ${color};
            animation: pulseGlow 1.8s infinite ease-out;
          "></div>
        ` : ''}
        <div style="
          width: 26px;
          height: 26px;
          border-radius: 50%;
          background: #090e17;
          border: 2px solid ${color};
          box-shadow: 0 0 12px ${color}88;
          display: flex;
          align-items: center;
          justify-content: center;
          color: ${color};
          font-family: 'JetBrains Mono', monospace;
          font-size: 11px;
          font-weight: 700;
        ">
          ${text}
        </div>
      </div>
    `,
    iconSize: [32, 32],
    iconAnchor: [16, 16],
    popupAnchor: [0, -18]
  });
};

// Map auto-fit bounds controller
function MapBoundsController({ coordinates }) {
  const map = useMap();
  useEffect(() => {
    if (coordinates && coordinates.length > 0) {
      const bounds = L.latLngBounds(coordinates);
      map.fitBounds(bounds, { padding: [50, 50], maxZoom: 8 });
    }
  }, [coordinates, map]);
  return null;
}

export function GeoHopMap({ trajectoryData, originData }) {
  const [selectedHop, setSelectedHop] = useState(null);

  if (!trajectoryData || !trajectoryData.trajectory || trajectoryData.trajectory.length === 0) {
    return (
      <div className="glass-panel" style={{ padding: '30px', textAlign: 'center' }}>
        <p style={{ color: 'var(--text-muted)' }}>No relay hops with geographic coordinates parsed from headers.</p>
      </div>
    );
  }

  const hopsWithGeo = trajectoryData.trajectory.filter(
    h => h.geo && h.geo.lat !== 0 && h.geo.lon !== 0 && h.geo.countryCode !== 'LAN'
  );

  const polylineCoords = hopsWithGeo.map(h => [h.geo.lat, h.geo.lon]);

  // Center on origin hop or first available
  const originHop = trajectoryData.originHop || hopsWithGeo[0] || { geo: { lat: 20, lon: 0 } };
  const defaultCenter = [originHop.geo?.lat || 20, originHop.geo?.lon || 0];

  return (
    <div className="glass-panel" style={{ padding: '20px', position: 'relative' }}>
      {/* Header Bar */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '12px',
        marginBottom: '16px'
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <div style={{
            width: '32px',
            height: '32px',
            borderRadius: '8px',
            background: 'rgba(0, 240, 255, 0.12)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center'
          }}>
            <Navigation size={18} color="#00f0ff" />
          </div>
          <div>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 700, margin: 0, color: '#fff' }}>
              Multi-Hop Transmission GeoTrace & Flight Path
            </h3>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              Reconstructed SMTP relay hops across global Autonomous Systems (ASNs)
            </span>
          </div>
        </div>

        {/* Legend Badges */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.75rem' }}>
          <span className="badge badge-red" style={{ fontSize: '0.7rem' }}>
            <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: 'var(--accent-red)' }} />
            Origin (Hop 1)
          </span>
          <span className="badge badge-amber" style={{ fontSize: '0.7rem' }}>
            <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: 'var(--accent-amber)' }} />
            Relay Server
          </span>
          <span className="badge badge-green" style={{ fontSize: '0.7rem' }}>
            <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: 'var(--accent-green)' }} />
            Recipient MX
          </span>
        </div>
      </div>

      {/* Map Container */}
      <div style={{
        height: '420px',
        width: '100%',
        borderRadius: 'var(--radius-md)',
        overflow: 'hidden',
        border: '1px solid var(--border-subtle)',
        position: 'relative'
      }}>
        <MapContainer
          center={defaultCenter}
          zoom={3}
          style={{ height: '100%', width: '100%' }}
          scrollWheelZoom={true}
        >
          {/* CartoDB Dark Matter High-Tech Tile Layer */}
          <TileLayer
            attribution='&copy; <a href="https://carto.com/">CARTO</a>'
            url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
            maxZoom={18}
          />

          <MapBoundsController coordinates={polylineCoords} />

          {/* Polyline connecting hops */}
          {polylineCoords.length > 1 && (
            <Polyline
              positions={polylineCoords}
              pathOptions={{
                color: '#00f0ff',
                weight: 3,
                dashArray: '6, 8',
                opacity: 0.85
              }}
            />
          )}

          {/* Hop Markers */}
          {hopsWithGeo.map((hop, idx) => {
            const isOrigin = hop.isOrigin;
            const isDest = hop.isFinalDestination;
            let markerColor = '#ffaa00'; // Amber relay
            let markerText = `${hop.hopNumber}`;

            if (isOrigin) {
              markerColor = '#ff3366'; // Red origin
              markerText = '1';
            } else if (isDest) {
              markerColor = '#00e676'; // Green destination
              markerText = `${hop.hopNumber}`;
            }

            const icon = createCyberMarker(markerColor, markerText, isOrigin);

            return (
              <Marker
                key={`hop-${hop.hopNumber}-${idx}`}
                position={[hop.geo.lat, hop.geo.lon]}
                icon={icon}
                eventHandlers={{
                  click: () => setSelectedHop(hop)
                }}
              >
                <Popup>
                  <div style={{ minWidth: '220px', fontSize: '0.8rem', lineHeight: 1.4 }}>
                    <div style={{
                      fontWeight: 700,
                      color: markerColor,
                      borderBottom: '1px solid rgba(255,255,255,0.1)',
                      paddingBottom: '4px',
                      marginBottom: '6px',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center'
                    }}>
                      <span>HOP #{hop.hopNumber}: {isOrigin ? 'ORIGIN NODE' : isDest ? 'FINAL MX' : 'TRANSIT RELAY'}</span>
                      <span className="font-mono" style={{ fontSize: '0.7rem' }}>+{hop.delaySeconds}s</span>
                    </div>

                    <div style={{ marginBottom: '4px' }}>
                      <span style={{ color: '#94a3b8' }}>IP Address: </span>
                      <span className="font-mono" style={{ color: '#00f0ff', fontWeight: 600 }}>{hop.ip}</span>
                    </div>

                    <div style={{ marginBottom: '4px' }}>
                      <span style={{ color: '#94a3b8' }}>Location: </span>
                      <span style={{ color: '#fff' }}>{hop.geo.city}, {hop.geo.country}</span>
                    </div>

                    <div style={{ marginBottom: '4px' }}>
                      <span style={{ color: '#94a3b8' }}>ISP / ASN: </span>
                      <span style={{ color: '#fff' }}>{hop.geo.isp} ({hop.geo.asn})</span>
                    </div>

                    <div style={{ marginBottom: '4px' }}>
                      <span style={{ color: '#94a3b8' }}>Category: </span>
                      <span style={{ color: isOrigin ? '#ff3366' : '#ffaa00', fontWeight: 600 }}>
                        {hop.geo.connectionType?.replace(/_/g, ' ')}
                      </span>
                    </div>

                    <div style={{ fontSize: '0.72rem', color: '#94a3b8', fontStyle: 'italic', marginTop: '6px' }}>
                      {hop.geo.threatNote}
                    </div>
                  </div>
                </Popup>
              </Marker>
            );
          })}
        </MapContainer>

        {/* Floating Origin Node Card Overlay */}
        {originHop && originHop.geo && (
          <div style={{
            position: 'absolute',
            bottom: '16px',
            left: '16px',
            zIndex: 999,
            background: 'rgba(10, 16, 26, 0.88)',
            backdropFilter: 'blur(8px)',
            border: '1px solid rgba(255, 51, 102, 0.4)',
            borderRadius: 'var(--radius-md)',
            padding: '12px 16px',
            maxWidth: '320px',
            boxShadow: '0 8px 24px rgba(0,0,0,0.6)'
          }} className="no-print">
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '4px' }}>
              <ShieldAlert size={16} color="var(--accent-red)" />
              <span style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--accent-red)', textTransform: 'uppercase' }}>
                Originating Node (Earliest Reliable Hop)
              </span>
            </div>
            <div className="font-mono" style={{ fontSize: '0.9rem', fontWeight: 700, color: '#00f0ff' }}>
              {originHop.ip}
            </div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-main)', marginTop: '2px' }}>
              {originHop.geo.city}, {originHop.geo.country}
            </div>
            <div style={{ fontSize: '0.72rem', color: 'var(--text-secondary)', marginTop: '2px' }}>
              {originHop.geo.isp} • <span style={{ color: 'var(--accent-amber)' }}>{originHop.geo.connectionType?.replace(/_/g, ' ')}</span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
