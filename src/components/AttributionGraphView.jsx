import React, { useState, useEffect, useRef } from 'react';
import { Network, ShieldCheck, ShieldAlert, Info, ZoomIn, ZoomOut, RotateCcw } from 'lucide-react';

export function AttributionGraphView({ attribution }) {
  const [selectedNode, setSelectedNode] = useState(null);
  const containerRef = useRef(null);
  const [nodes, setNodes] = useState([]);
  const [links, setLinks] = useState([]);
  const [draggingNode, setDraggingNode] = useState(null);

  useEffect(() => {
    if (!attribution || !attribution.nodes || attribution.nodes.length === 0) return;

    // Initialize layout coordinates in a circular/star graph arrangement
    const width = 740;
    const height = 400;
    const centerX = width / 2;
    const centerY = height / 2;

    const initialNodes = attribution.nodes.map((node, index) => {
      // Place ACTOR_CLUSTER at center
      if (node.id === 'ACTOR_CLUSTER') {
        return { ...node, x: centerX, y: centerY, vx: 0, vy: 0 };
      }

      // Distribute other nodes radially around center
      const angle = (index / (attribution.nodes.length - 1)) * 2 * Math.PI;
      const radius = 140 + (index % 2 === 0 ? 30 : -20);
      return {
        ...node,
        x: centerX + radius * Math.cos(angle),
        y: centerY + radius * Math.sin(angle),
        vx: 0,
        vy: 0
      };
    });

    setNodes(initialNodes);
    setLinks(attribution.links || []);
    if (initialNodes.length > 0) {
      setSelectedNode(initialNodes[0]);
    }
  }, [attribution]);

  const handleMouseDown = (nodeId) => {
    setDraggingNode(nodeId);
    const found = nodes.find(n => n.id === nodeId);
    if (found) setSelectedNode(found);
  };

  const handleMouseMove = (e) => {
    if (!draggingNode || !containerRef.current) return;
    const rect = containerRef.current.getBoundingClientRect();
    const mouseX = e.clientX - rect.left;
    const mouseY = e.clientY - rect.top;

    setNodes(prev => prev.map(n => {
      if (n.id === draggingNode) {
        return { ...n, x: Math.max(30, Math.min(710, mouseX)), y: Math.max(30, Math.min(370, mouseY)) };
      }
      return n;
    }));
  };

  const handleMouseUp = () => {
    setDraggingNode(null);
  };

  const getNodeColor = (type, risk) => {
    if (type === 'actor') return risk === 'danger' ? '#ff3366' : '#00e676';
    if (type === 'target') return '#ffaa00';
    if (type === 'sink') return '#ff3366';
    if (type === 'attachment') return '#ff3366';
    if (type === 'ip') return '#00f0ff';
    if (type === 'domain') return '#b388ff';
    if (type === 'asn') return '#64748b';
    return '#00f0ff';
  };

  if (!attribution) return null;

  return (
    <div className="glass-panel" style={{ padding: '20px' }}>
      {/* Title Bar */}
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
            background: 'rgba(179, 136, 255, 0.12)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center'
          }}>
            <Network size={18} color="#b388ff" />
          </div>
          <div>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 700, margin: 0, color: '#fff' }}>
              Threat Actor & Infrastructure Correlation Graph
            </h3>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              Interactive relational topology correlating Campaign Cluster, Origin IP, ASN, Domains, and Linked Drop Sinks
            </span>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Attribution Confidence:</span>
          <span className={`badge ${
            attribution.attributionConfidence === 'HIGH' || attribution.attributionConfidence === 'VERY_HIGH'
              ? 'badge-cyan' : 'badge-amber'
          }`}>
            {attribution.attributionConfidence} CONFIDENCE
          </span>
        </div>
      </div>

      {/* Main Interactive Graph Canvas & Side Inspector */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 280px', gap: '16px', alignItems: 'start' }}>
        {/* SVG Graph Viewport */}
        <div
          ref={containerRef}
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
          onMouseLeave={handleMouseUp}
          style={{
            height: '400px',
            width: '100%',
            background: '#070b13',
            borderRadius: 'var(--radius-md)',
            border: '1px solid var(--border-subtle)',
            position: 'relative',
            overflow: 'hidden',
            cursor: draggingNode ? 'grabbing' : 'default',
            userSelect: 'none'
          }}
        >
          <svg width="100%" height="100%" viewBox="0 0 740 400" style={{ display: 'block' }}>
            {/* Draw Links */}
            {links.map((link, idx) => {
              const sourceNode = nodes.find(n => n.id === link.source);
              const targetNode = nodes.find(n => n.id === link.target);
              if (!sourceNode || !targetNode) return null;

              const midX = (sourceNode.x + targetNode.x) / 2;
              const midY = (sourceNode.y + targetNode.y) / 2;

              return (
                <g key={`link-${idx}`}>
                  <line
                    x1={sourceNode.x}
                    y1={sourceNode.y}
                    x2={targetNode.x}
                    y2={targetNode.y}
                    stroke={link.severity === 'critical' ? 'rgba(255, 51, 102, 0.6)' : 'rgba(0, 240, 255, 0.3)'}
                    strokeWidth={link.severity === 'critical' ? 2 : 1.5}
                    strokeDasharray={link.severity === 'critical' ? '4, 4' : 'none'}
                  />
                  {/* Link Label */}
                  <text
                    x={midX}
                    y={midY}
                    fill="#94a3b8"
                    fontSize="9px"
                    fontFamily="var(--font-mono)"
                    textAnchor="middle"
                    style={{ pointerEvents: 'none', background: '#070b13' }}
                  >
                    {link.relationship}
                  </text>
                </g>
              );
            })}

            {/* Draw Nodes */}
            {nodes.map(node => {
              const isSelected = selectedNode?.id === node.id;
              const isActor = node.type === 'actor';
              const color = getNodeColor(node.type, node.risk);

              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x}, ${node.y})`}
                  onMouseDown={(e) => {
                    e.stopPropagation();
                    handleMouseDown(node.id);
                  }}
                  style={{ cursor: 'pointer' }}
                >
                  {/* Outer pulse for actor or selected */}
                  {(isActor || isSelected) && (
                    <circle
                      r={isActor ? 32 : 24}
                      fill="none"
                      stroke={color}
                      strokeWidth="1.5"
                      opacity="0.5"
                      strokeDasharray="3, 3"
                    />
                  )}

                  {/* Base Circle */}
                  <circle
                    r={isActor ? 24 : 16}
                    fill="#0a0f1d"
                    stroke={color}
                    strokeWidth={isSelected ? 3 : 2}
                    style={{
                      filter: `drop-shadow(0 0 ${isSelected ? 10 : 5}px ${color}88)`,
                      transition: 'stroke-width 0.2s'
                    }}
                  />

                  {/* Center Dot or Icon Label */}
                  <circle
                    r={isActor ? 6 : 4}
                    fill={color}
                  />

                  {/* Node Label Text */}
                  <text
                    y={isActor ? 36 : 28}
                    textAnchor="middle"
                    fill={isSelected ? '#ffffff' : '#cbd5e1'}
                    fontSize={isActor ? '11px' : '10px'}
                    fontWeight={isActor || isSelected ? '700' : '500'}
                    fontFamily="var(--font-mono)"
                    style={{ pointerEvents: 'none' }}
                  >
                    {node.label.length > 22 ? `${node.label.substring(0, 20)}...` : node.label}
                  </text>
                </g>
              );
            })}
          </svg>

          <div style={{ position: 'absolute', bottom: '8px', right: '12px', fontSize: '0.68rem', color: 'var(--text-muted)' }}>
            Click or drag nodes to inspect relationships
          </div>
        </div>

        {/* Selected Node Inspector Card */}
        <div style={{
          background: 'rgba(15, 23, 42, 0.7)',
          border: '1px solid var(--border-subtle)',
          borderRadius: 'var(--radius-md)',
          padding: '16px',
          height: '400px',
          overflowY: 'auto'
        }}>
          {selectedNode ? (
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '8px' }}>
                <span className="badge badge-purple" style={{ fontSize: '0.65rem' }}>
                  {selectedNode.type?.toUpperCase()} NODE
                </span>
              </div>

              <h4 style={{ fontSize: '1rem', fontWeight: 700, color: '#fff', margin: '0 0 8px 0', wordBreak: 'break-word' }}>
                {selectedNode.label}
              </h4>

              <div style={{
                background: 'rgba(0,0,0,0.3)',
                padding: '10px',
                borderRadius: '6px',
                fontSize: '0.76rem',
                lineHeight: 1.4,
                marginBottom: '12px'
              }}>
                {selectedNode.type === 'actor' && (
                  <>
                    <div style={{ color: 'var(--text-secondary)', marginBottom: '4px' }}>
                      <strong>Actor Classification:</strong>
                      <br /><span style={{ color: 'var(--accent-red)' }}>{selectedNode.actorType}</span>
                    </div>
                    <div style={{ color: 'var(--text-secondary)' }}>
                      <strong>Forensic Assessment:</strong>
                      <br />{selectedNode.attributionRationale}
                    </div>
                  </>
                )}

                {selectedNode.type === 'ip' && (
                  <>
                    <div><strong>City:</strong> {selectedNode.city || 'Unknown'}</div>
                    <div><strong>Country:</strong> {selectedNode.country || 'Unknown'}</div>
                    <div><strong>Connection:</strong> <span style={{ color: 'var(--accent-amber)' }}>{selectedNode.connectionType}</span></div>
                  </>
                )}

                {selectedNode.type === 'domain' && (
                  <>
                    <div><strong>Domain Age:</strong> {selectedNode.ageDays} days</div>
                    <div><strong>Registrar:</strong> {selectedNode.registrar}</div>
                  </>
                )}

                {selectedNode.type === 'target' && (
                  <>
                    <div><strong>Target Brand:</strong> Protected Corporate Identity</div>
                    <div><strong>Similarity Index:</strong> <span style={{ color: 'var(--accent-red)' }}>{selectedNode.similarity}</span></div>
                  </>
                )}

                {selectedNode.type === 'sink' && (
                  <>
                    <div style={{ color: 'var(--accent-red)', fontWeight: 600 }}>
                      Exfiltration / Reply Drop Sink
                    </div>
                    <div style={{ fontSize: '0.72rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
                      Adversary receives victim replies at this external address to evade corporate boundary logging.
                    </div>
                  </>
                )}

                {selectedNode.type === 'attachment' && (
                  <>
                    <div><strong>Payload:</strong> {selectedNode.label}</div>
                    <div style={{ color: 'var(--accent-red)', marginTop: '4px' }}>{selectedNode.note}</div>
                  </>
                )}
              </div>

              <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                Node ID: <span className="font-mono">{selectedNode.id}</span>
              </div>
            </div>
          ) : (
            <div style={{ textAlign: 'center', color: 'var(--text-muted)', paddingTop: '60px' }}>
              <Info size={28} style={{ margin: '0 auto 8px auto', opacity: 0.5 }} />
              <p>Select any node in the graph to inspect correlated metadata</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
