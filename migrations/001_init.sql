--
-- PostgreSQL database dump
--


-- Dumped from database version 18.7
-- Dumped by pg_dump version 18.7

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: indicators; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.indicators (
    id bigint NOT NULL,
    pulse_id text NOT NULL,
    indicator text NOT NULL,
    type text,
    is_active boolean,
    created timestamp with time zone
);


--
-- Name: pulses; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.pulses (
    id text NOT NULL,
    name text,
    description text,
    author_name text,
    tlp text,
    created timestamp with time zone,
    modified timestamp with time zone
);


--
-- Name: indicators indicators_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.indicators
    ADD CONSTRAINT indicators_pkey PRIMARY KEY (pulse_id, id);


--
-- Name: pulses pulses_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.pulses
    ADD CONSTRAINT pulses_pkey PRIMARY KEY (id);


--
-- Name: indicators indicators_pulse_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.indicators
    ADD CONSTRAINT indicators_pulse_id_fkey FOREIGN KEY (pulse_id) REFERENCES public.pulses(id) ON DELETE CASCADE;


--
-- PostgreSQL database dump complete
--


