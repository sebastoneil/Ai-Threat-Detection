import React from 'react';
import { Server, Clock, AlertTriangle, CheckCircle, ShieldAlert, ArrowDown } from 'lucide-react';

export function RelayHopTimeline({ trajectoryData }) {
  if (!trajectoryData || !trajectoryData.trajectory || trajectoryData.trajectory.length === 0) {
    return null;
  }

  const { trajectory } = trajectoryData;

  return (
    <div className="glass-panel" style={{ padding: '20px' }}>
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
            background: 'rgba(255, 170, 0, 0.12)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center'
          }}>
            <Clock size={18} color="#ffaa00" />
          </div>
          <div>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 700, margin: 0, color: '#fff' }}>
              Chronological Relay Hop Chain & Latency Timeline
            </h3>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              Step-by-step SMTP transmission path parsed in reverse-chronological order (Earliest Hop 1 → Recipient MX)
            </span>
          </div>
        </div>
        <span className="badge badge-cyan">
          {trajectory.length} TOTAL HOPS RECONSTRUCTED
        </span>
      </div>

      {/* Table / Hop Stream */}
      <div style={{ overflowX: 'auto' }}>
        <table style={{
          width: '100%',
          borderCollapse: 'separate',
          borderSpacing: '0 8px',
          fontSize: '0.82rem'
        }}>
          <thead>
            <tr style={{ color: 'var(--text-muted)', textAlign: 'left', fontSize: '0.72rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              <th style={{ padding: '6px 12px' }}>Hop #</th>
              <th style={{ padding: '6px 12px' }}>Role / Status</th>
              <th style={{ padding: '6px 12px' }}>From Node (IP)</th>
              <th style={{ padding: '6px 12px' }}>By Node (Receiver)</th>
              <th style={{ padding: '6px 12px' }}>Geographic Origin</th>
              <th style={{ padding: '6px 12px' }}>ISP / ASN</th>
              <th style={{ padding: '6px 12px' }}>Delay (Latency)</th>
            </tr>
          </thead>
          <tbody>
            {trajectory.map((hop, idx) => {
              const isOrigin = hop.isOrigin;
              const isFinal = hop.isFinalDestination;
              const isDelaySpike = hop.delaySeconds > 180;

              return (
                <tr
                  key={`timeline-hop-${hop.hopNumber}-${idx}`}
                  style={{
                    background: isOrigin ? 'rgba(255, 51, 102, 0.08)' : 'rgba(15, 23, 42, 0.65)',
                    border: isOrigin ? '1px solid rgba(255, 51, 102, 0.3)' : '1px solid var(--border-subtle)',
                    borderRadius: '8px'
                  }}
                >
                  {/* Hop Number */}
                  <td style={{ padding: '10px 12px', borderTopLeftRadius: '8px', borderBottomLeftRadius: '8px' }}>
                    <span className={`badge ${isOrigin ? 'badge-red' : isFinal ? 'badge-green' : 'badge-amber'}`} style={{ fontFamily: 'var(--font-mono)' }}>
                      #{hop.hopNumber}
                    </span>
                  </td>

                  {/* Role */}
                  <td style={{ padding: '10px 12px' }}>
                    {isOrigin ? (
                      <span style={{ color: 'var(--accent-red)', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '4px' }}>
                        <ShieldAlert size={14} /> Origin Node
                      </span>
                    ) : isFinal ? (
                      <span style={{ color: 'var(--accent-green)', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '4px' }}>
                        <CheckCircle size={14} /> Inbound MX
                      </span>
                    ) : (
                      <span style={{ color: 'var(--accent-amber)', fontWeight: 600 }}>
                        Transit Relay
                      </span>
                    )}
                  </td>

                  {/* From Host & IP */}
                  <td style={{ padding: '10px 12px' }}>
                    <div className="font-mono" style={{ color: '#00f0ff', fontWeight: 600 }}>
                      {hop.ip}
                    </div>
                    <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', maxWidth: '180px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {hop.fromHost}
                    </div>
                  </td>

                  {/* By Host */}
                  <td style={{ padding: '10px 12px' }}>
                    <div className="font-mono" style={{ color: 'var(--text-main)', maxWidth: '180px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {hop.byHost}
                    </div>
                    <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                      Protocol: {hop.protocol}
                    </div>
                  </td>

                  {/* Location */}
                  <td style={{ padding: '10px 12px' }}>
                    <div style={{ color: '#fff', fontWeight: 600 }}>
                      {hop.geo?.country || 'Unknown'}
                    </div>
                    <div style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>
                      {hop.geo?.city || 'Unknown City'}
                    </div>
                  </td>

                  {/* ISP & ASN */}
                  <td style={{ padding: '10px 12px' }}>
                    <div style={{ color: 'var(--text-secondary)', maxWidth: '160px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {hop.geo?.isp || 'Unknown ISP'}
                    </div>
                    <div className="font-mono" style={{ fontSize: '0.7rem', color: 'var(--accent-purple)' }}>
                      {hop.geo?.asn || 'AS Unknown'}
                    </div>
                  </td>

                  {/* Transit Delay */}
                  <td style={{ padding: '10px 12px', borderTopRightRadius: '8px', borderBottomRightRadius: '8px' }}>
                    <div style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '4px',
                      color: isDelaySpike ? 'var(--accent-amber)' : 'var(--text-secondary)',
                      fontWeight: isDelaySpike ? 700 : 500
                    }}>
                      <Clock size={13} />
                      <span className="font-mono">+{hop.delaySeconds}s</span>
                    </div>
                    {isDelaySpike && (
                      <div style={{ fontSize: '0.68rem', color: 'var(--accent-amber)' }}>
                        Queue Latency
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
