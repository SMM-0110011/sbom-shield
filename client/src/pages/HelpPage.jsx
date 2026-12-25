import { useNavigate } from "react-router-dom";
import Help from "../Help.jsx";

export default function HelpPage() {
  const navigate = useNavigate();
  return (
    <section className="card">
      <Help onClose={() => navigate("/dashboard")} />
    </section>
  );
}
